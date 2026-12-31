# Checking Linux analysis regressions

Use a quiet Linux x86-64 machine with GCC, bubblewrap, working unprivileged user
namespaces, process-tree access under `/proc`, and Python 3. Run from the
repository root. Keep the machine, power settings, build options, compiler,
and workload the same. Avoid concurrent builds or other benchmarks.
In containers, use an init process that reaps orphaned descendants, such
as `tini -s --` before `cargo`. The test waits for the worker tree to exit.

These thresholds apply to the Linux analysis harness. For native Windows
and Linux GUI latency, project I/O and process-tree memory, use the
[desktop comparison](desktop-performance.md#alternate-two-local-builds).
For a small input-matched comparison with Ghidra 12.2, use the
[headless function workload](matched-function-performance.md). Keep each
report family separate.

## Record a reference

Run this on the reference revision. Use a clean checkout when recording a
baseline for later use.

```sh
GHIDRA_RUST_BENCH_MODE=latency GHIDRA_RUST_BENCH_REPEATS=9 \
  cargo +1.98.1 test --release --locked \
  --test analysis_baseline -- --ignored --nocapture
```

Save the printed `target/analysis-baseline/baseline-*.json` path. Each run
writes a new file. Use the exact path, absolute if using another worktree.
The default is three repetitions per fixture. A smoke run accepts 1–20,
and comparisons require at least three. Use nine or more for decisions.
Earlier unversioned reports lack result fingerprints and need a fresh run.

## Check a candidate

On the revision under test, set the reference path explicitly. The same
command measures the new build, prints its report path, and checks that
exact report. A failed comparison fails the test and leaves both files intact.

```sh
GHIDRA_RUST_BENCH_BASELINE=/absolute/path/to/reference.json \
GHIDRA_RUST_BENCH_MODE=latency GHIDRA_RUST_BENCH_REPEATS=9 \
  cargo +1.98.1 test --release --locked \
  --test analysis_baseline -- --ignored --nocapture
```

To recheck saved reports without building or running a worker, use the
standalone comparator. Omit `--format json` for a short table. JSON includes
the medians, median absolute deviations (MADs), limits, percentage changes
and output mismatches by repetition. Percent change is null for a zero
reference median.

```sh
python3 -I scripts/compare-analysis-baseline.py reference.json candidate.json --format json
```

| Comparator exit | Meaning |
| --- | --- |
| 0 | No failing checks, possibly with noise warnings |
| 1 | A sustained increase exceeded its limit or analysis output changed |
| 2 | Reports incompatible or incomplete, invalid data or unstable reference outputs |

The test runs locally and remains opt-in. No baseline is chosen, promoted or
uploaded automatically. Python is only needed for comparison.

## Sampling modes

Both modes collect memory at request boundaries and record the collection
time. `latency` skips snapshots during pending requests. It can miss transient
memory peaks. The Linux default, `memory`, also samples during requests after
a 10 ms interval. This can delay polling. Total elapsed time through first
decompilation includes boundary samples in both modes. The comparison shows
the median of each run's average cost per memory snapshot. Some snapshots
fall outside that timed interval, so do not subtract the cost from the total.

On kernels without per-thread `children` files, the sampler indexes parent
IDs and process start times from `/proc` instead. It reads memory only for
the measured process tree. This fallback scans up to 65,536 directory entries
and needs access to process status. Its cost depends on the host process count.
Keep the PID namespace and background workload consistent across revisions.

## What the checks mean

The [Linux worker baseline](analysis-performance.md#linux-worker-baseline)
runs fresh workers in a persistent instrumented client. The comparison checks
the harness, CPU model and available parallelism, kernel, compiler versions,
engine fingerprint, recorded build flags, sampling mode and process-tree
method, sampling interval, fixture order, repetitions, input hashes and
sizes, both function addresses, cache budget and visits.
The build flags distinguish `desktop-profile` from `capture,performance`
because the profiler enables additional tracing. Record a new reference
after updating the harness.
The worker and test executables may change between builds. Matching metadata
cannot establish that two machines or their loads are equivalent.

Every repetition must match the reference's function inventory, discovery
statuses, call, data and address evidence, and both functions' graph and
decompilation results, including mappings and semantics. The table identifies
fixtures with partial discovery in the reference. Matching partial results
can pass. A changed hash can indicate an intentional change. Review it before
adopting a new reference.
Identical outputs do not prove semantic correctness. Use the
[differential corpus](analysis-performance.md#differential-comparison-with-ghidra)
to measure discovery and call accuracy against ground truth.

For each fixture and metric, check the candidate median against the reference
median plus the **largest** of the relative allowance, absolute allowance,
and three times the reference MAD. MAD is the median distance from the
sample median. Candidate noise cannot widen the limit.

For a median over the limit, compare every candidate value with every
reference value for that metric. An increase fails the check if at least
90% of those pairs have a higher candidate value. Otherwise it appears as a
noise warning. For nine runs per build this takes 73 of 81 pairs. This rule
filters some scheduling noise. It is a heuristic, with no statistical
confidence guarantee. Output changes fail even in a single repetition.

| Metric | Relative allowance | Absolute allowance |
| --- | ---: | ---: |
| Worker startup through first validated decompilation | 15% | 5 ms |
| Spawn, open, discovery, graph, decompilation, second function misses, shutdown | 20% | 2 ms |
| Per-run p95 cached lookup and adoption | 25% | 0.001 ms |
| Cache charge | 10% | 4 KiB |
| Peak summed RSS and PSS, PSS with results cached, client PSS after close | 10% | 4 MiB |

These are starting thresholds for investigation. Repeat flagged comparisons
in reverse order on the same host to check for load or thermal drift.
Requests include polling and can incur a 1 ms sleep. Process-tree samples
can miss brief peaks and double-count shared pages in RSS. After close,
the worker has exited and analysis results have been dropped. The client
allocator and accumulated report rows remain. An increase alone does not
prove a leak. These checks exclude native frame presentation, project I/O
and Ghidra timings.

## Linux repeatability check on 2026-12-27

Two runs of each mode used the same clean release build at `e10693d4ccdf`,
with Rust 1.98.1, GCC 14.2.0 and Linux 6.18.64 on a shared x86-64 AMD EPYC
9V74 host with four logical CPUs available. Each run used 15 rounds. The
order was latency, memory, memory, latency. The sampler used parent IDs.

Each cell shows the **reference / repeat** medians. Times come from latency
mode. Discovery sums the seed batch request times. Decompile measures the
first function request after its graph. Total starts before worker launch
and ends after validating the first decompilation mappings. Peak PSS is the
highest sampled sum per run across the client and descendants in memory mode.

| Fixture | Open (ms) | Discovery (ms) | Decompile (ms) | Total (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64-ELF | 170.51 / 155.92 | 5.64 / 6.68 | 16.38 / 16.40 | 241.06 / 216.79 | 62.95 / 62.86 |
| ARM64-ELF | 136.77 / 125.88 | 2.26 / 2.26 | 2.23 / 3.40 | 178.98 / 172.77 | 56.87 / 56.65 |
| ARM64-PE | 137.71 / 156.40 | 2.22 / 2.40 | 2.40 / 2.23 | 181.87 / 199.68 | 56.91 / 57.00 |
| ARM64-MachO | 144.44 / 190.71 | 2.71 / 2.33 | 3.31 / 2.39 | 188.38 / 241.61 | 57.07 / 57.15 |
| ARM64-PE-metadata | 175.35 / 173.84 | 4.39 / 3.48 | 2.24 / 2.19 | 242.50 / 230.57 | 57.03 / 56.88 |
| ARM64-PE-metadata-8MiB | 278.58 / 193.47 | 3.35 / 3.55 | 2.31 / 2.22 | 333.82 / 248.11 | 80.90 / 80.95 |
| x86-64-ELF-300-seeds | 184.64 / 157.05 | 51.42 / 54.96 | 16.40 / 15.68 | 334.30 / 266.05 | 63.57 / 63.24 |

Both comparisons passed. In memory mode, ARM64-PE-metadata open time rose
from 144.37 to 191.97 ms. Only 62.7% of pairs were slower, so this produced
a noise warning. The latency runs spent 8.41 / 8.55 ms per memory snapshot.
A separate three-round latency control in a private PID namespace measured
1.89 ms per snapshot. This illustrates how much the observer can cost.

All 420 fresh workers produced matching results per fixture. The 126,000
cached visits required zero worker requests. All seven fixtures reported
`analysis_partial = true`. The benchmark drains the seed queue and leaves
the optional pattern and pointer discovery phases disabled. These results
establish repeatability for this workload only. Record a local reference
before evaluating changes on another machine.
