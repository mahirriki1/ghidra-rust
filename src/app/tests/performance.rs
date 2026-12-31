//! Repeatable in-process workloads. The desktop runner measures actual windows,
//! worker processes and project I/O separately.
use super::*;
use crate::{
    call_analysis::CallIndex,
    result_store::{FunctionKey, ProgramContext, ResultStore, Retained},
    search::{MemoryPattern, MemorySearchSpec, SearchBinding, SearchDomain, SearchStop},
};
use std::hint::black_box;

fn measure<T>(name: &str, units: usize, run: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = black_box(run());
    let ns = started.elapsed().as_nanos();
    println!("hot_path {name} {units} {ns}");
    result
}

#[test]
#[ignore = "release benchmark, run serially with --nocapture"]
fn hot_path_inventory_and_filter() {
    let mut app = keyboard_app();
    let info = app.info.as_mut().unwrap();
    let size = MAX_FUNCTIONS as u64 * 16;
    info.file_len = size;
    info.sections[0].file_size = size;
    info.sections[0].size = size;
    info.functions = (0..MAX_FUNCTIONS as u64)
        .map(|i| FunctionInfo {
            address: 0x1000 + i * 16,
            name: format!("Fn_{i:06}"),
        })
        .collect();
    let calls = CallAnalysis {
        references: (0..MAX_CALL_REFERENCES as u64)
            .map(|i| CallReference {
                caller: 0x1000 + (i / 128) * 128,
                address: 0x1000 + i,
                target: 0x1000 + i * 16,
            })
            .collect(),
        functions_examined: MAX_ANALYSIS_FUNCTIONS,
        decode_attempts: MAX_CALL_REFERENCES,
        ..Default::default()
    };
    measure("inventory_validation", MAX_FUNCTIONS, || {
        calls.validate(info, &info.functions).unwrap()
    });
    let index = measure("reference_index", MAX_CALL_REFERENCES, || {
        CallIndex::new(calls)
    });
    assert_eq!(index.incoming.len(), MAX_CALL_REFERENCES);
    assert_eq!(index.outgoing.len(), MAX_ANALYSIS_FUNCTIONS);
    for i in 0..MAX_CALL_REFERENCES {
        assert_eq!(index.incoming[&(0x1000 + i as u64 * 16)], [i]);
    }
    app.rebuild_filter();
    for (name, query) in [
        ("filter_first", "fn_12"),
        ("filter_hex", "1abc"),
        ("filter_hex_next", "1abcd"),
    ] {
        app.function_filter = query.into();
        measure(name, MAX_FUNCTIONS, || {
            app.restart_filter();
            while !app.step_filter(Duration::from_secs(1)) {}
        });
        let expected: Vec<_> = app
            .info
            .as_ref()
            .unwrap()
            .functions
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.name.to_lowercase().contains(query) || format!("{:x}", f.address).contains(query)
            })
            .map(|(i, _)| i)
            .collect();
        assert_eq!(app.filtered_functions, expected);
    }
}

#[test]
#[ignore = "release benchmark, run serially with --nocapture"]
fn hot_path_memory_search() {
    let mut bytes = vec![0u8; 8 << 20];
    let positions = [0, MAX_SEARCH_STEP_BYTES as usize - 3, bytes.len() - 6];
    for at in positions {
        bytes[at..at + 6].copy_from_slice(b"AbCdEf");
    }
    let domain = SearchDomain::new(
        &[SectionInfo {
            name: ".data".into(),
            address: 0x1000,
            size: bytes.len() as u64,
            file_offset: 0,
            file_size: bytes.len() as u64,
            executable: false,
        }],
        bytes.len() as u64,
    )
    .unwrap();
    for (name, spec) in [
        (
            "literal",
            MemorySearchSpec::hex("41 62 43 64 45 66").unwrap(),
        ),
        (
            "wildcard",
            MemorySearchSpec::hex("?? 62 43 ?? 45 66").unwrap(),
        ),
        (
            "folded",
            MemorySearchSpec {
                pattern: MemoryPattern::Ascii {
                    text: "aBCDef".into(),
                },
                match_case: false,
            },
        ),
    ] {
        let pattern = spec.compile().unwrap();
        let hits = measure(name, bytes.len(), || {
            let mut cursor = domain.start();
            let mut found = Vec::new();
            let mut scanned = 0;
            for page in 0..MAX_SEARCH_STEPS {
                let request = Request::SearchMemory {
                    binding: SearchBinding {
                        binary_sha256: "a".repeat(64),
                        generation: 1,
                        search_id: 1,
                        worker_epoch: 1,
                        page,
                    },
                    spec: spec.clone(),
                    cursor,
                    remaining_results: MAX_SEARCH_RESULTS - found.len(),
                };
                let context = domain.request_context(&request).unwrap();
                let reply = domain.scan(&bytes, &pattern, &context).unwrap();
                found.extend(reply.hits.into_iter().map(|h| h.address - 0x1000));
                scanned += reply.scanned;
                if reply.stop == SearchStop::Complete {
                    break;
                }
                cursor = reply.next_cursor.unwrap();
            }
            assert_eq!(scanned, bytes.len() as u64);
            found
        });
        assert_eq!(hits, positions.map(|p| p as u64));
    }
}

struct Payload(usize);
impl Retained for Payload {
    fn retained_bytes(&self) -> Option<usize> {
        Some(self.0)
    }
}

#[test]
#[ignore = "release benchmark, run serially with --nocapture"]
fn hot_path_cache_pressure() {
    const ROWS: usize = 4096;
    let context = Arc::new(ProgramContext {
        listing_state: String::new(),
        debug_state: String::new(),
        binary_sha256: "a".repeat(64),
        engine_fingerprint: "fixture",
        signature_fingerprint: "fixture",
        signature_state: String::new(),
        inventory_state: String::new(),
        function_name_state: String::new(),
    });
    let key = |address| FunctionKey {
        context: context.clone(),
        address,
    };
    let mut store = ResultStore::<Payload, Payload>::new(16 << 20);
    store.set_context(context.clone());
    for address in 0..ROWS as u64 {
        assert!(
            store
                .admit_graph(&key(address), Payload(2048), ResultOrigin::Computed, None)
                .stored()
        );
    }
    let pinned = store.lookup(&key(0), "").graph.unwrap();
    let lease = measure("cache_evict", ROWS, || {
        store.reserve_transient((8 << 20) - 128, &[]).unwrap()
    });
    assert!(store.usage().charged <= store.usage().budget);
    assert!(store.lookup(&key(0), "").graph.is_some());
    assert!(store.lookup(&key(1), "").graph.is_none());
    assert!(store.lookup(&key(ROWS as u64 - 1), "").graph.is_some());
    drop(lease);
    let impossible = measure("cache_rejected", ROWS, || {
        store.reserve_transient(16 << 20, &[])
    });
    assert!(impossible.is_none());
    let hits = (0..ROWS as u64)
        .filter(|&i| store.lookup(&key(i), "").graph.is_some())
        .count();
    println!("cache_survivors {hits}");
    drop(pinned);
}

#[test]
#[ignore = "requires a trusted staged desktop and original 8 MiB benchmark fixture"]
fn hot_path_worker_transfer() {
    let exe = PathBuf::from(std::env::var_os("GHIDRA_RUST_HOT_WORKER").unwrap());
    let binary = PathBuf::from(std::env::var_os("GHIDRA_RUST_HOT_BINARY").unwrap());
    let mut worker =
        WorkerClient::start_using_executable(egui::Context::default(), &binary, &exe).unwrap();
    let mut exchange = |request| {
        let id = worker.send(request).unwrap();
        let deadline = Instant::now() + WORKER_REQUEST_TIMEOUT;
        loop {
            match worker.poll() {
                Some(WorkerEvent::Reply(reply)) if reply.id == id => break reply.response,
                None if Instant::now() < deadline => std::thread::yield_now(),
                _ => panic!("missing or mismatched worker reply"),
            }
        }
    };
    let Response::Opened { info, .. } = exchange(Request::Open {
        path: binary.to_str().unwrap().to_owned(),
        debug: Default::default(),
    }) else {
        panic!("failed to open fixture")
    };
    let input = std::fs::read(&binary).unwrap();
    let section = info.sections.iter().max_by_key(|s| s.file_size).unwrap();
    let total = 8 << 20;
    assert!(section.file_size >= total as u64);
    let offset = section.file_offset as usize;
    measure("worker_bytes", total, || {
        for start in (0..total).step_by(MAX_BYTE_READ) {
            let address = section.address + start as u64;
            let Response::Bytes {
                address: got,
                bytes,
            } = exchange(Request::Bytes {
                address,
                length: MAX_BYTE_READ,
            })
            else {
                panic!("missing byte reply")
            };
            assert_eq!(address, got);
            assert_eq!(bytes, input[offset + start..offset + start + MAX_BYTE_READ]);
        }
    });
    worker
        .protection()
        .bind_snapshot(&info)
        .unwrap()
        .verify_current_snapshot()
        .unwrap();
    worker.stop_and_wait().unwrap();
}
