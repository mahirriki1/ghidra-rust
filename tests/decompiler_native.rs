//! Original C/C++ applications through the real, contained worker. The test
//! only opens the images for analysis. No fixture code is loaded or executed.
#![cfg(all(target_arch = "x86_64", any(windows, target_os = "linux")))]

use ghidra_rust::{
    class_tables::TableAbi,
    client::{WorkerClient, WorkerEvent},
    model::{BinaryInfo, FunctionView, ListingBinding, Request, Response, function_at},
    selection::validate_mappings,
    semantic::SemanticInfo,
};
use object::{Object, ObjectSymbol};
use std::{
    collections::BTreeMap,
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
        let Response::Decompiled {
            text,
            mappings,
            semantics,
            address: result,
        } = request(&mut self.worker, Request::Decompile { address })
        else {
            panic!("expected pseudocode for {symbol}")
        };
        assert_eq!(address, result);
        assert!(!mappings.is_empty(), "{symbol} has no engine mappings");
        validate_mappings(&text, &mappings, &self.info.sections).unwrap();
        semantics
            .validate(&text, address, &self.info.sections)
            .unwrap();
        (text, semantics)
    }
}

fn inspect(path: &Path, abi: TableAbi) {
    let bytes = std::fs::read(path).unwrap();
    let mut sample = Sample::open(path);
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
            .unwrap_or_else(|| panic!("{}: no {name} in {report:x?}", path.display()));
        let slots = report.slots(index).unwrap();
        assert!(slots.len() >= 2, "{name} lost methods: {slots:x?}");
        assert_ne!(slots[0], slots[1]);
        assert!(
            slots[..2]
                .iter()
                .all(|&method| function_at(&sample.info.functions, method).is_some())
        );
        methods.push(slots[0]);
    }
    assert_ne!(methods[0], methods[1]);
    assert!(
        report
            .tables
            .iter()
            .all(|t| t.address != sample.symbols["callback_array"])
    );
    let leaf = sample.entry("apply_bias");
    let slot = sample.graph("through_constant_slot");
    assert!(
        slot.calls.iter().any(|c| c.target.is_none()
            && c.inferred
                .is_some_and(|hint| hint.target == leaf && hint.pointer_slot.is_some())),
        "missing read-only callback in {slot:x?}"
    );
    for symbol in ["runtime_callback", "choose_callback", "dispatch_sample"] {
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
    for name in [
        "update_reading",
        "sum_words",
        "indexed_word",
        "recursive_samples",
        "dispatch_sample",
    ] {
        let _ = sample.decompile(name);
    }
    sample.worker.stop_and_wait().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), bytes);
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
        let output = directory.path().join("application");
        let layout = directory.path().join("layout.o");
        assert!(
            Command::new("gcc")
                .args([optimization, "-fno-inline", "-fno-pie", "-c"])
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
                    "-fno-pie",
                    "-no-pie",
                    "-Wl,-z,relro"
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
