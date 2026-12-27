# Checking Linux analysis regressions

Use a quiet Linux x86-64 machine with GCC, bubblewrap, working unprivileged user
namespaces, process-tree access under `/proc`, and Python 3. Run from the
repository root. Keep the machine, power settings, build options, compiler,
and workload the same. Avoid concurrent builds or other benchmarks.
In containers, use an init process that reaps orphaned descendants, such
as `tini -s --` before `cargo`. The test waits for the worker tree to exit.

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
decompilation includes boundary samples in both modes.

On kernels without per-thread `children` files, the sampler indexes parent
IDs and process start times from `/proc` instead. It reads memory only for
the measured process tree. This fallback scans up to 65,536 directory entries
and needs access to process status. Its cost depends on the host process count.

## What the checks mean

The [Linux worker baseline](analysis-performance.md#linux-worker-baseline)
runs fresh workers in a persistent instrumented client. The comparison checks
the harness, CPU model and available parallelism, kernel, compiler versions,
engine fingerprint, recorded build flags, sampling mode and process-tree
method, sampling interval, fixture order, repetitions, input hashes and
sizes, both function addresses, cache budget and visits.
The worker and test executables may change between builds. Matching metadata
cannot establish that two machines or their loads are equivalent.

Every repetition must match the reference's function inventory, discovery
statuses, call, data and address evidence, and both functions' graph and
decompilation results, including mappings and semantics. A changed hash can
indicate an intentional change. Review it before adopting a new reference.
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
