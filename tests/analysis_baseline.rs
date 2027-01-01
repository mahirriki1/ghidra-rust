//! Opt-in Linux analysis-client baseline, not a GUI or cross-tool benchmark.
#![recursion_limit = "256"]
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod common;
mod inventory;
mod measurement;
mod result_measurement;

use ghidra_rust::client::{WorkerClient, WorkerEvent};
use ghidra_rust::model::{Request, Response};
use ghidra_rust::{project, selection, session};
use measurement::{Memory, SAMPLE_INTERVAL, Sampler, TreeSource};
use object::{Object, ObjectSymbol};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn digest(value: &impl serde::Serialize) -> String {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, value).unwrap();
    format!("{:x}", hash.finalize())
}

fn harness_hash() -> String {
    // Bind the measurement protocol, not the application code under test.
    digest(&(
        include_str!("analysis_baseline.rs"),
        include_str!("measurement/mod.rs"),
        include_str!("result_measurement/mod.rs"),
        include_str!("inventory/mod.rs"),
    ))
}

fn build_flags_hash() -> String {
    // Record differences without copying raw flags or local paths to the report.
    let mut overrides: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            name.starts_with("CARGO_PROFILE_RELEASE_")
                || matches!(
                    name.as_ref(),
                    "RUSTFLAGS"
                        | "CARGO_ENCODED_RUSTFLAGS"
                        | "CARGO_BUILD_RUSTFLAGS"
                        | "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
                )
        })
        .collect();
    overrides.sort_unstable();
    digest(&(
        cfg!(feature = "performance"),
        cfg!(feature = "test-hooks"),
        cfg!(feature = "capture"),
        // Adds tracing on top of capture and performance.
        cfg!(feature = "desktop-profile"),
        overrides,
    ))
}

fn repeats() -> usize {
    match std::env::var("GHIDRA_RUST_BENCH_REPEATS") {
        Err(std::env::VarError::NotPresent) => 3,
        value => value
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| (1..=20).contains(n))
            .expect("GHIDRA_RUST_BENCH_REPEATS must be 1–20"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum MeasurementMode {
    Latency,
    Memory,
}

impl MeasurementMode {
    fn from_env() -> Self {
        match std::env::var("GHIDRA_RUST_BENCH_MODE") {
            // Preserve the original Linux baseline's in-flight sampling.
            Err(std::env::VarError::NotPresent) => Self::Memory,
            Ok(value) if value == "memory" => Self::Memory,
            Ok(value) if value == "latency" => Self::Latency,
            _ => panic!("GHIDRA_RUST_BENCH_MODE must be latency or memory"),
        }
    }
}

impl Sampler {
    fn request(
        &mut self,
        mode: MeasurementMode,
        worker: &mut WorkerClient,
        request: Request,
    ) -> (Response, f64, Memory) {
        let start = Instant::now();
        let id = worker.send(request).unwrap();
        let mut previous = None;
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "Baseline request timed out"
            );
            if mode == MeasurementMode::Memory && self.last.elapsed() >= SAMPLE_INTERVAL {
                self.sample();
            }
            match worker.poll() {
                Some(WorkerEvent::Reply(reply)) => {
                    assert_eq!(reply.id, id);
                    if let Response::Progress { progress } = reply.response {
                        progress.validate_after(previous.as_ref()).unwrap();
                        previous = Some(progress);
                        continue;
                    }
                    assert!(
                        !matches!(reply.response, Response::Error { .. }),
                        "{:?}",
                        reply.response
                    );
                    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.;
                    return (reply.response, elapsed_ms, self.sample());
                }
                Some(WorkerEvent::Failed(error)) => {
                    panic!("Contained baseline worker failed: {error}")
                }
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

struct Fixture {
    name: &'static str,
    path: PathBuf,
    function: u64,
}

fn command_text(command: &mut Command) -> String {
    let output = command.output().expect("Baseline metadata command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn compile_fixture(source: &Path, output: &Path) {
    // Keep DWARF, but don't put random tempdir names or checkout paths into
    // the input. Either would also change the linker's ELF build ID.
    let parent = source.parent().unwrap();
    let compiled = Command::new("gcc")
        .current_dir(parent)
        .args(["-g", "-O0", "-fno-pie", "-no-pie", "-fno-inline"])
        .arg(format!("-ffile-prefix-map={}=/fixtures", parent.display()))
        .arg(source.file_name().unwrap())
        .arg("-o")
        .arg(output)
        .output()
        .expect("Baseline requires GCC");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
}

fn fixtures(directory: &Path) -> Vec<Fixture> {
    let c = directory.join("original-x86-64-ELF");
    compile_fixture(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.c"),
        &c,
    );
    let bytes = fs::read(&c).unwrap();
    let image = object::File::parse(bytes.as_slice()).unwrap();
    let function = image
        .symbols()
        .find(|symbol| symbol.name().ok() == Some("branch_loop"))
        .unwrap()
        .address();
    let mut fixtures = vec![Fixture {
        name: "x86-64-ELF",
        path: c,
        function,
    }];
    for (name, (bytes, base), offset) in [
        ("ARM64-ELF", common::elf(true), 48),
        ("ARM64-PE", common::pe(), 48),
        ("ARM64-MachO", common::macho(), 48),
        ("ARM64-PE-metadata", common::arm64_pe_metadata(), 0xa0),
        ("ARM64-PE-metadata-8MiB", common::arm64_pe_metadata(), 0xa0),
    ] {
        let path = directory.join(name);
        fs::write(&path, bytes).unwrap();
        if name.ends_with("8MiB") {
            // File-backed padding exercises full-image retention without
            // allocating a second large fixture buffer in the client process.
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(8 * 1024 * 1024)
                .unwrap();
        }
        fixtures.push(Fixture {
            name,
            path,
            function: base + offset,
        });
    }
    let source = directory.join("many-seeds.c");
    let mut text = String::from("int f299(void);\nint f000(void) { return f299() + 1; }\n");
    for n in 1..300 {
        text.push_str(&format!("int f{n:03}(void) {{ return {n}; }}\n"));
    }
    text.push_str("int main(void) { return f000(); }\n");
    fs::write(&source, text).unwrap();
    let path = directory.join("many-seeds");
    compile_fixture(&source, &path);
    let bytes = fs::read(&path).unwrap();
    let image = object::File::parse(bytes.as_slice()).unwrap();
    let function = image
        .symbols()
        .find(|s| s.name().ok() == Some("f000"))
        .unwrap()
        .address();
    fixtures.push(Fixture {
        name: "x86-64-ELF-300-seeds",
        path,
        function,
    });
    fixtures
}

#[test]
fn sampler_follows_children_and_grandchildren_of_a_test_thread() {
    use std::io::Read;
    // Wait for cat to echo a byte so both processes are alive. The shell
    // has a command after cat so it can't replace itself with cat.
    let mut child = Command::new("sh")
        .args(["-c", "cat; :"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    let mut sampler = Sampler::new(std::process::id());
    let measured = sampler.sample();
    // Exercise the fallback explicitly and ensure the test process itself
    // isn't counted when the root is the shell.
    let mut subtree = Sampler::new(child.id());
    subtree.source = TreeSource::ParentIds;
    let fallback = subtree.sample();
    assert!(child.wait().unwrap().success());
    assert_eq!(fallback.processes, 2);
    assert_eq!(subtree.children.len(), 1);
    assert!(measured.processes >= 3);
    assert!(sampler.children.contains_key(&child.id()));
    assert!(
        subtree
            .children
            .keys()
            .all(|pid| sampler.children.contains_key(pid))
    );
    assert!(!subtree.descendants_alive());
}

#[test]
fn fixture_identity_survives_a_fresh_build_directory() {
    let build = || {
        let directory = tempfile::tempdir().unwrap();
        fixtures(directory.path())
            .into_iter()
            .map(|fixture| {
                (
                    fixture.name,
                    fixture.function,
                    session::fingerprint(&fixture.path).unwrap(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(build(), build());
}

#[test]
#[ignore = "Opt-in instrumented Linux baseline; run --release --test analysis_baseline -- --ignored --nocapture"]
fn profile_contained_analysis_client() {
    if cfg!(debug_assertions) {
        panic!("Run the baseline with --release");
    }
    let repeats = repeats();
    let mode = MeasurementMode::from_env();
    let reference = std::env::var_os("GHIDRA_RUST_BENCH_BASELINE");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = root.join("target/analysis-baseline");
    fs::create_dir_all(&output).unwrap();
    let directory = tempfile::Builder::new()
        .prefix("fixtures-")
        .tempdir_in(&output)
        .unwrap();
    let fixtures = fixtures(directory.path());
    let names: Vec<_> = fixtures.iter().map(|fixture| fixture.name).collect();
    let executable = Path::new(env!("CARGO_BIN_EXE_ghidra-rust"));
    let executable_sha256 = session::fingerprint(executable).unwrap();
    let sampler_executable_sha256 =
        session::fingerprint(&std::env::current_exe().unwrap()).unwrap();
    let git_commit = command_text(Command::new("git").args(["rev-parse", "HEAD"]));
    let worktree_dirty =
        !command_text(Command::new("git").args(["status", "--porcelain"])).is_empty();
    let compiler = command_text(Command::new("rustc").arg("-vV"));
    let gcc = command_text(Command::new("gcc").arg("--version"));
    let mut rows = Vec::new();
    // Spread each fixture's samples across the run to reduce sensitivity to
    // brief load spikes. Keep the order identical across builds.
    for repeat in 1..=repeats {
        for fixture in &fixtures {
            let input_sha256 = session::fingerprint(&fixture.path).unwrap();
            let input_bytes = fs::metadata(&fixture.path).unwrap().len();
            let mut sampler = Sampler::new(std::process::id());
            let before_start = sampler.sample();
            let start = Instant::now();
            let mut worker = WorkerClient::start_using_executable(
                eframe::egui::Context::default(),
                &fixture.path,
                executable,
            )
            .unwrap();
            let spawn_ms = start.elapsed().as_secs_f64() * 1000.;
            let (Response::Opened { info, .. }, open_ms, loaded_memory) = sampler.request(
                mode,
                &mut worker,
                Request::Open {
                    loader: Default::default(),
                    debug: Default::default(),
                    path: fixture.path.to_string_lossy().into_owned(),
                },
            ) else {
                panic!("Expected Opened");
            };
            assert_eq!(info.sha256, input_sha256);
            let mut state = ghidra_rust::discovery::Discovery::new(
                ghidra_rust::call_analysis::code_address(&info, info.entry).then_some(info.entry),
                info.functions.iter().map(|f| f.address),
                info.functions_truncated,
            );
            let mut functions = info.functions.clone();
            let mut inventory = inventory::Inventory::default();
            let mut discover_ms = 0.;
            let mut reply_bytes = 0;
            let mut batch_metrics = Vec::new();
            while let Some(request) = state.begin(1, 1, 0) {
                let request = inventory.bind(request);
                let (Response::DiscoveryBatch { mut batch }, elapsed, _) =
                    sampler.request(mode, &mut worker, request.clone())
                else {
                    panic!("Expected discovery batch");
                };
                reply_bytes += serde_json::to_vec(&Response::DiscoveryBatch {
                    batch: batch.clone(),
                })
                .unwrap()
                .len();
                discover_ms += elapsed;
                batch_metrics.push(
                    serde_json::json!({ "functions": batch.analysis.functions_examined,
                    "decode_attempts": batch.analysis.decode_attempts, "request_ms": elapsed,
                    "reply_bytes": serde_json::to_vec(&batch).unwrap().len() }),
                );
                inventory
                    .commit(&mut state, &info, &request, &mut batch)
                    .unwrap();
                functions = inventory.functions().to_vec();
            }
            let analysis = state.snapshot();
            let second_start = Instant::now();
            assert!(
                state.begin(1, 1, 0).is_none(),
                "Completed seeds must not repeat"
            );
            let second_ms = second_start.elapsed().as_secs_f64() * 1000.;
            let second = ghidra_rust::model::CallAnalysis::default();
            let second_functions = &functions;
            let (Response::Graph { view }, graph_ms, _) = sampler.request(
                mode,
                &mut worker,
                Request::Graph {
                    address: fixture.function,
                },
            ) else {
                panic!("Expected Graph");
            };
            let (response, decompile_ms, retained_memory) = sampler.request(
                mode,
                &mut worker,
                Request::Decompile {
                    address: fixture.function,
                },
            );
            let Response::Decompiled { text, mappings, .. } = &response else {
                panic!("Expected Decompiled");
            };
            selection::validate_mappings(text, mappings, &info.sections).unwrap();
            assert!(!mappings.is_empty());
            let through_decompile_ms = start.elapsed().as_secs_f64() * 1000.;
            assert!(sampler.max_processes >= 2, "Worker memory was not sampled");
            let graph_blocks = view.blocks.len();
            let pseudocode_bytes = text.len();
            let semantic_ranges = mappings.len();
            // Hash validated outputs outside the first-decompilation timing.
            // Keep work counters separate: reducing work can be intentional.
            assert_eq!(view.address, fixture.function);
            let a_result = digest(&(&view, &response));
            let snapshot = std::sync::Arc::new(state.save());
            let discovery = digest(&(
                &functions,
                &snapshot.done,
                &snapshot.pending,
                &snapshot.limited,
                &snapshot.failed,
                &analysis.references,
                analysis.unresolved_calls,
                analysis.skipped_fallthrough_calls,
                analysis.data.as_ref().map(|d| (&d.references, d.partial)),
                analysis
                    .addresses
                    .as_ref()
                    .map(|a| (&a.references, a.partial)),
            ));
            let mut cached = result_measurement::CachedResults::new(&info, &functions);
            cached.publish(snapshot);
            cached.admit(&info, view, response);
            let other = info
                .functions
                .iter()
                .find(|f| f.address != fixture.function)
                .unwrap()
                .address;
            let (Response::Graph { view: other_view }, other_graph_ms, _) =
                sampler.request(mode, &mut worker, Request::Graph { address: other })
            else {
                panic!("Graph B");
            };
            let (other_code, other_decompile_ms, _) =
                sampler.request(mode, &mut worker, Request::Decompile { address: other });
            assert_eq!(other_view.address, other);
            let b_result = digest(&(&other_view, &other_code));
            cached.admit(&info, other_view, other_code);
            let cached_visits = cached.measure([fixture.function, other]);
            let cache_retained_memory = sampler.sample();
            let stop = Instant::now();
            drop(worker);
            while sampler.descendants_alive() {
                assert!(
                    stop.elapsed() < Duration::from_secs(10),
                    "Worker was not reaped"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let shutdown_ms = stop.elapsed().as_secs_f64() * 1000.;
            assert_eq!(session::fingerprint(&fixture.path).unwrap(), input_sha256);
            let mut row = serde_json::json!({
                "fixture": fixture.name, "repeat": repeat, "input_sha256": input_sha256,
                "input_bytes": input_bytes, "function_address": format!("{:#x}", fixture.function),
                "B_function_address": format!("{other:#x}"), "discovery_sha256": discovery,
                "A_result_sha256": a_result, "B_result_sha256": b_result,
                "spawn_ms": spawn_ms, "open_ms": open_ms, "discover_ms": discover_ms,
                "graph_ms": graph_ms, "decompile_ms": decompile_ms,
                "through_decompile_ms": through_decompile_ms, "shutdown_ms": shutdown_ms,
                "client_before_start": before_start, "loaded_memory": loaded_memory,
                "retained_results_memory": retained_memory,
                "observed_peak_sum_rss_kib": sampler.peak_rss_kib,
                "observed_peak_sum_pss_kib": sampler.peak_pss_kib,
                "memory_samples": sampler.samples, "max_processes": sampler.max_processes,
                "sampling_ms": sampler.collection.as_secs_f64() * 1000.,
                "max_sample_gap_ms": sampler.max_gap.as_secs_f64() * 1000.,
                "new_functions": functions.iter().filter(|f| ghidra_rust::model::function_at(&info.functions, f.address).is_none()).count(),
                "second_functions_examined": second.functions_examined, "second_decode_attempts": second.decode_attempts,
                "second_discover_ms": second_ms, "discovery_reply_bytes": reply_bytes, "batches": batch_metrics,
                "second_new_functions": second_functions.iter().filter(|f| ghidra_rust::model::function_at(&functions, f.address).is_none()).count(),
                "known_functions": functions.len(), "functions_examined": analysis.functions_examined,
                "decode_attempts": analysis.decode_attempts, "confirmed_calls": analysis.references.len(),
                "data_accesses": analysis.data.as_ref().map(|data| data.references.len()),
                "data_operations_charged": analysis.data.as_ref().map(|data| data.operations_charged),
                "data_candidates": analysis.data.as_ref().map(|data| data.accesses_examined),
                "data_unresolved": analysis.data.as_ref().map(|data| data.unresolved_accesses),
                "data_omitted": analysis.data.as_ref().map(|data| data.omitted_accesses),
                "data_unsupported_instructions": analysis.data.as_ref().map(|data| data.unsupported_instructions),
                "data_partial": analysis.data.as_ref().map(|data| data.partial),
                "analysis_partial": analysis.partial, "graph_blocks": graph_blocks,
                "pseudocode_bytes": pseudocode_bytes, "semantic_ranges": semantic_ranges,
                "cached_visits": cached_visits, "cache_retained_memory": cache_retained_memory,
                "B_graph_miss_ms": other_graph_ms, "B_decompile_miss_ms": other_decompile_ms,
            });
            // The measured client stays alive, including its allocator and report rows.
            drop((cached, inventory, state, functions, analysis, info));
            let closed = sampler.sample();
            assert_eq!(closed.processes, 1, "Expected only the client after close");
            row["client_after_close"] = serde_json::json!(closed);
            rows.push(row);
        }
    }
    assert_eq!(
        session::fingerprint(executable).unwrap(),
        executable_sha256,
        "Worker executable changed during measurement"
    );
    let cpu_info = fs::read_to_string("/proc/cpuinfo").unwrap();
    let cpu_model = cpu_info
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == "model name")
        .expect("CPU model")
        .1
        .trim();
    let report = serde_json::json!({
        "document_type": "linux_analysis_baseline", "schema_version": 1,
        "fixtures": names, "repeats": repeats, "cpu_model": cpu_model,
        "harness_sha256": harness_hash(), "build_flags_sha256": build_flags_hash(),
        "scope": "instrumented analysis client plus all observed descendants; no native GUI",
        "platform": std::env::consts::ARCH,
        "kernel": fs::read_to_string("/proc/sys/kernel/osrelease").unwrap().trim(),
        "logical_cpus_available": std::thread::available_parallelism().unwrap().get(),
        "git_commit": git_commit, "worktree_dirty": worktree_dirty,
        "rustc": compiler, "gcc": gcc,
        "engine_fingerprint": project::ENGINE_FINGERPRINT,
        "worker_executable_sha256": executable_sha256,
        "sampler_executable_sha256": sampler_executable_sha256,
        "tree_source": TreeSource::detect(), "measurement_mode": mode,
        "sample_interval_ms": SAMPLE_INTERVAL.as_millis(), "runs": rows,
        "limitations": ["Samples are non-atomic estimates; they can miss short peaks and skew aggregate totals",
            "RSS sums can count shared pages more than once; PSS apportions shared pages",
            "Sampling perturbs timings; the client allocator persists between fresh-worker runs",
            "Fixture preparation, builds, rendering and project I/O are outside the timed scope",
            "Fixture creation and identity hashing warm filesystem caches; these are not cold-cache timings",
            "No Ghidra timing or memory comparison is implied"],
    });
    let mut file = tempfile::Builder::new()
        .prefix("baseline-")
        .suffix(".json")
        .tempfile_in(&output)
        .unwrap();
    serde_json::to_writer_pretty(&mut file, &report).unwrap();
    file.write_all(b"\n").unwrap();
    let (_, path) = file.keep().unwrap();
    println!("Analysis baseline: {}", path.display());
    if let Some(reference) = reference {
        let status = Command::new("python3")
            .arg("-I")
            .arg(root.join("scripts/compare-analysis-baseline.py"))
            .arg("--")
            .arg(reference)
            .arg(path)
            .status()
            .expect("Comparison requires Python 3");
        assert!(
            status.success(),
            "Analysis baseline comparison failed: {status}"
        );
    }
}
