# Native Windows and Linux desktop benchmarks

Use the [desktop runner](../scripts/benchmark-desktop.py) to time the native
application from process launch through a verified project reopen. The
[worker baseline](analysis-regressions.md) measures analysis requests and
process-tree memory separately.

The [Windows results from 30 December 2026](native-performance-results.md)
include the initial Open regression, paired desktop timings, worker image
ownership and the effect of a power change on the sampling conditions.

The [Windows Open follow-up](windows-open-performance.md) separates
reader validation from desktop adoption, compares sparse and dense images,
and reports memory for the desktop and workers at the same checkpoints.

## Record and check

Use a quiet x86-64 host with OpenGL, Python 3 and Rust 1.98.1 via rustup.
On Linux use an X11 display, bubblewrap, working unprivileged user namespaces,
GCC and GNU nm. On native Windows use 64-bit Python, x64 MSVC Build Tools
with vswhere and a Windows SDK. Use `python` in place of `python3` if needed.
Use the same display, compositor, refresh rate, power profile, compiler and
build settings each time. Keep the benchmark window visible and untouched.
A dedicated display is best. In containers use an init that reaps children.

From the repository root, record a reference on a clean revision.

```sh
python3 -I -B scripts/benchmark-desktop.py --repeats 9
```

For memory and idle CPU, record a separate reference. This mode needs access
to the measured processes through Windows Tool Help and process counters or
Linux `/proc` and `smaps_rollup`. Both modes use the Python standard library.

```sh
python3 -I -B scripts/benchmark-desktop.py --resources --repeats 9
```

The runner builds the locked release binary with `capture,performance` and
uses a private project directory and temporary paths. On Linux it selects
X11 and supplies private XDG data, config and cache locations. Build artifacts go under
`target/desktop-baseline/build` unless you set `CARGO_TARGET_DIR`. Use a
dedicated target directory for this instrumented build. The desktop scenario
is disabled in ordinary builds. No workflow runs it in CI.

Each suite writes a new `target/desktop-baseline/desktop-*.json`. Save the
exact printed path. On the candidate revision, supply that file to measure
and check the new build. The runner inherits the reference's round count and
measurement mode.

```sh
python3 -I -B scripts/benchmark-desktop.py --baseline /absolute/path/to/reference.json
```

For an offline check, supply both reports. This mode needs only Python and
the repository scripts. Omit `--format json` to print the table.

```sh
python3 -I -B scripts/benchmark-desktop.py --compare reference.json candidate.json --format json
```

| Exit | Meaning |
| --- | --- |
| 0 | Recorded or passed. Check for noise warnings and missed targets. |
| 1 | Sustained regression or changed result evidence |
| 2 | Invalid measurement, failed workflow, unstable reference or incompatible reports |

The default is three rounds. Use one for a smoke test and at least nine for
decisions. Comparisons require 3–20 rounds. A comparison failure leaves
the candidate report available. No report is promoted automatically.

The offline comparison computes frame maxima and listing-to-code delays
from the original version 1 samples. You can replay two compatible older
reports together. New version 2 reports add worker launch measurements,
machine-wide CPU load, native compiler identity and optional larger inputs.
Record a new reference when the runner changes because its source is part
of the measurement fingerprint.

### Alternate two local builds

For a before/after comparison, freeze two instrumented builds in new
directories. `--revision` uses a temporary Git archive of a **trusted local
commit** and requires Python with tarfile's data extraction filter. Without
it the runner builds the current working tree, including any edits. Record
the full commits and keep each binary with its `build.json`. Only run staged
executables you trust. Digests check consistency, not authorship.

```powershell
python -I -B scripts/benchmark-desktop.py --stage-build target/before --revision BEFORE_COMMIT
python -I -B scripts/benchmark-desktop.py --stage-build target/after --revision AFTER_COMMIT
python -I -B scripts/benchmark-desktop.py --pair target/before target/after --large --repeats 9
python -I -B scripts/benchmark-desktop.py --pair target/before target/after --large --resources --repeats 3
```

Use `--scale` in place of `--large` to include both 8 MiB data layouts
alongside the small, expanded and large inputs. For a comparison that
also isolates individual operations, add `--with-hot-paths` to **both**
staging commands. This freezes the release library test and the
[worker-profile client](desktop-profiling.md#compare-engine-image-loading).
Keep the additional executables with `hot-paths.json` for comparison and
out of application packages.

By default the ignored operation tests must match in both revisions.
To measure an older compatible revision with newer tests, add
`--overlay-hot-paths` to its `--revision` and `--with-hot-paths` command.
This copies only [the test module](../src/app/tests/performance.rs) into
the private archive after building the original desktop and client.
The manifest records both the original and measured test digests.
The desktop scenario must still match exactly.

```powershell
python -I -B scripts/benchmark-hot-paths.py target/before target/after --repeats 9
```

The [operation runner](../scripts/benchmark-hot-paths.py) alternates the
two builds after a warm-up pair. It checks exact hits on an 8 MiB buffer,
including long near-misses, validates 262,144 functions and groups 16,384
references in ordered and shuffled target order. It records the allocation
capacity of the row vectors in both directions, excluding map nodes and
payloads. It exercises name and hexadecimal address filters and measures
successful and rejected reservations in a 4,096-entry cache with one pinned
result. It reports how many entries remain available after pressure.
A second cache workload fills 1,024 graph and pseudocode pairs, takes
128 bounded snapshots, keeps 128 pairs pinned and admits 512 more graphs.
The charges are simulated. An additional 8,192 lookups verify survivors.
The byte-transfer test
reads 8 MiB through the production client in 64 KiB requests and checks
every reply against the generated fixture. Worker startup is outside this
interval. The JSON includes MiB/s for each byte workload and host CPU use
over each complete probe process.
Filter counts refer to the original inventory, including for a refinement
that can reuse earlier matches. The runner reports milliseconds and fails
if fewer entries survive, index row capacity grows, or a median exceeds the baseline by more than
20%, 0.1 ms and three baseline median absolute deviations, with the candidate
slower in at least 90% of all pairwise comparisons.

Both builds must have the same native scenario. The runner checks the
executable digests, runner, Rust compiler, flags, display and fixture
identity. Each build gets one uncounted warm-up on the small input.
Measured launches run serially, switching which build goes first between
rounds and adjacent fixtures. The JSON stores each position in `order`.
Compare on the same host and OS. The sampled load is the fraction of
all system CPU time in use during each launch, including the workload.
Record any competing work and repeat noisy runs when the machine is quiet.

To verify local fixture reproducibility before measuring, set
`GHIDRA_RUST_TEST_PERF_FIXTURES=1` for
`python -I -B -m unittest discover -s scripts -p test_desktop_baseline.py`.
This opt-in test builds each input in two different temporary directories
and compares both the image SHA-256 and linker symbol addresses.

For a Windows smoke test of interactive filtering, use the original
`sample.c` PE and matching test worker from the [Windows build](windows.md).
Set `GHIDRA_RUST_TEST_PE` and, for a library-only run, point
`GHIDRA_RUST_TEST_WORKER` at that worker. Run the native viewport in its
own test process so it has one event loop.

```powershell
cargo test --locked --lib --features test-hooks native_windows_open_filter_and_navigate -- --ignored --test-threads=1
```

This check launches a binary, feeds only the test viewport a mixed-case
function name in two steps, replaces it with a hexadecimal address and
requires navigation to the exported function. It skips desktop preferences.

## Workload

Each round launches a fresh desktop on two inputs in order. Linux uses
[sample.c](../tests/fixtures/sample.c). Windows uses the freestanding
[desktop.c](../tests/fixtures/desktop.c), with exported entry points and
exact addresses from the linker map. The expanded input adds 1,024 functions
and 2 MiB of mapped data. `--large` adds a third input with the same extra
functions and 32 MiB of mapped data. The harness builds them locally and
never executes them. A large data region exercises reading, hashing, scans,
project I/O and memory. It does not simulate 32 MiB of executable code.
The `--scale` inputs include two additional runs with the same 1,024
extra functions and 8 MiB of mapped data. One has long zero-filled regions
like the 2 and 32 MiB cases. The other uses deterministic nonzero data
to exercise the full-copy path. Compare each build on the same layout.

1. Launch the application with the fixture path. Dismiss the first-open
   analysis prompt. Wait for the selected instruction of `main` to be fully
   visible in the Program listing and for pseudocode to be available.
2. Wait for background pseudocode preparation to finish, navigate to
   `branch_loop` and wait for it to settle too. Revisit `main` from cache.
   Require immediate hits for the graph and pseudocode, the same result
   fingerprint and a visible instruction. Return to `branch_loop` from cache.
3. Start the default string and function analysis and alternate between two
   mapped instructions over 60 requested frames.
4. After analysis settles, search loaded function names for `branch_loop`.
   Then search memory for `D9 6E A5 ?? B7 C8`. Require complete results,
   the exact function and both six-byte matches at the marker offsets from
   the compiled fixture.
5. Save a new embedded project at a mapped instruction. Close the binary,
   verify the old client and view are gone, then open the project in the same
   desktop with a fresh worker. Require a visible instruction at the exact
   selection, saved graph and pseudocode, and the original binary SHA-256.
   Recomputing the displayed graph or decompilation during reopen fails.
6. Compare the saved and restored function inventory, graph, pseudocode,
   mappings, semantics, strings, discovery statuses and reference evidence.
   Reports retain hashes, counts and timing data. Temporary projects,
   traces and fixture binaries are removed when the run ends.

## Reading the results

Times are elapsed milliseconds. The runner uses the Linux monotonic clock or
Windows performance counter before process creation and at the end of the first non-discarded desktop
UI pass. The remaining phases use the existing application trace. A missing,
dropped, panicking, mixed-process or truncated trace fails the run.

| Field | Scope |
| --- | --- |
| `startup_ms` | Launch to first UI pass, including native initialization and initial open scheduling |
| `listing_ms`, `first_code_ms` | Launch to the first usable listing and the first pass with both listing and pseudocode |
| `listing_to_code_ms` | Additional wait for pseudocode from the listing marker, including scheduling and UI work. This can be zero if both arrive in one pass. |
| `initial_open_ms` | Initial worker Open dispatch through desktop reply adoption |
| `initial_to_reader_ms`, `initial_adoption_wait_ms`, `initial_adoption_ms` | Dispatch to reader validation, waiting for adoption and the adoption itself. Reopen has the same breakdown. |
| `initial_pre_window` | The launch task adopted the validated Open before handing the app to eframe |
| `initial_worker_ms`, `reopen_worker_ms` | Client setup, including protected input, worker process creation and transport setup, before dispatch |
| `initial_spawn_ms`, `reopen_spawn_ms` | Process creation within client setup, including Windows job setup or launching bubblewrap |
| `initial_worker_open`, `reopen_worker_open` | Windows worker's own Open, engine and scan-copy times and logical byte counts, joined by worker PID |
| `cached_ms` | Cached navigation request to the pass showing the selected instruction and pseudocode |
| `cached_adoption_ms` | Lookup and adoption within that navigation, reported separately for diagnosis |
| `cached_through_adoption_ms` | Navigation request through adoption, including retention of the outgoing listing and selection reset |
| `analysis_ms` | Start of the active frame sequence through adoption of automatic discovery, including strings |
| `text_ms`, `memory_ms` | Submission to a desktop pass with complete results, including scheduling and adoption |
| `save_ms`, `project_bytes` | Save request to completion on the desktop, and embedded project size |
| `reopen_ms` | Project open request to a pass with the restored selection, listing and pseudocode |
| `reopen_before_open_ms` | Time before sending Open, including file work, scheduling and worker startup |
| `reopen_open_ms` | Open dispatch through desktop reply adoption |
| `reopen_after_open_ms` | Remaining time through the restored UI pass |
| `frame_ui_p95_ms` | Per-run nearest-rank p95 wall time inside the app UI callback, summing extra layout passes |
| `frame_interval_p95_ms` | Per-run p95 gap between consecutive completed active UI passes, including rendering and scheduling between them |
| `frame_ui_max_ms`, `frame_interval_max_ms` | Longest callback time and longest interval within each 60-interval run. They can occur in different frames. |

Open times overlap other metrics. The three reopen components sum to
`reopen_ms`. Search timings exclude typing and opening the dialog.
On a command-line binary launch, worker setup and Open may overlap creation
of the native window. The dispatch deadline still starts when Open is sent.
On Windows a short-lived task can adopt the initial reply and start the
first Graph before eframe takes ownership. It only accepts a current
successful binary Open with at most 4,096 functions and 256 sections.
The handoff leaves late, stale, larger or unsuccessful replies in the
normal queue. Use `listing_ms` and `first_code_ms` to assess what a person
can see. A shorter adoption wait alone does not establish an earlier draw.
After attaching the window the desktop polls the ordinary worker queue
once so an already validated reply can begin setting up the listing.
The first pass can also take a ready small Graph reply after layout and
start background geometry work while the renderer presents the window.
This check runs only for the original launch request within 12 ms of
attachment. A deferred reply keeps its original position and arrival time.
Project files follow the normal project dialog and verification path.

When both components of a cached function are available as a different
function's panes are being drawn, the desktop can ask egui to replace the
old shapes with a second pass in the same frame. Only the first pass can
request it, within four milliseconds of starting to draw. Consecutive
switches, held keys, dialogs, work awaiting a worker and program changes
skip the request. The interval to the new UI pass can therefore be shorter
than one display interval. This metric ends when the new selection and
pseudocode have been drawn, before the buffer swap.

A fast 128-function discovery request can complete within the desktop's
eight-event poll. The worker sends Seeds, Calls at the start and at each
quarter of a full batch, Publish with the exact totals, then the result.
If a walk takes longer, the worker can also send progress at a function
boundary after 50 ms without a Calls update. The desktop still validates
every event and compares Publish with the result. Progress never extends
the request deadline.

While adopting a discovery batch, the desktop can check once more after
drawing a short, input-free frame. It never waits. A ready result goes through
normal validation and cache accounting. Symbol and linkage work still go
first. The program listing can use its turn to request visible bytes or
function bodies, or hold it until the current rows are ready. If the listing
declines the turn and the worker remains idle, discovery can send the next
batch before rendering. The check skips extra layout passes, foreground work,
dialogs, existing reservations and changes in program, worker, discovery run,
selection or annotation state.
The four-millisecond cutoff controls whether the extra work can start.
It does not bound total frame duration.

Windows workers flush a trace checkpoint after each terminal reply.
The runner requires a complete, healthy initial Open through publication
for each worker. Normal shutdown can truncate records after that checkpoint.
Linux desktop workers keep their cleared environment and isolated filesystem.
Use the [worker profiler](desktop-profiling.md#compare-engine-image-loading)
for byte counts inside a disposable Linux sandbox.

### Frame intervals

`frames_us` stores 60 pairs of interval and UI duration in microseconds.
The comparison uses the median of per-run p95s and the median of per-run
maxima. The nearest-rank p95 selects interval 57 of 60 in sorted order.
One long pause in every run can leave that statistic unchanged. Checking
the maxima catches recurring pauses while a single outlier in the suite
cannot by itself fail a comparison.

For diagnosis, `slowest_interval` locates the longest interval in the
candidate suite for each fixture. Round and interval numbers start at one.
Ties use the first occurrence. `ui_ms` covers the callbacks in that specific
interval. The remaining time can include rendering, scheduling and framework
work. The runner also reports the pooled p95s for intervals and UI callbacks
(`analysis_interval_p95_ms`, `analysis_ui_p95_ms`) and count over budget
(`analysis_over_budget`) for intervals that started with analysis active. Their number
varies by machine and load. This subset is diagnostic only. Idle time and
delayed repaints outside the active sequence do not count.

Frame intervals do not measure physical display presentation. A 16.67 ms
budget is a guide to 60 Hz responsiveness. Software rendering can dominate
the interval even when UI callbacks are short. Use comparable graphics
hardware for interactive performance claims.

To separate worker dispatch, reply handling, UI callbacks, drawing and the
return from a native buffer swap, use the [native desktop profiler](desktop-profiling.md).
The profiler has its own build and report format. Continue to use the
standard runner above for latency and resource comparisons.

## Desktop memory and idle CPU

`--resources` runs the same workflow. It checks the same results and gates
resource use separately. Reading process memory can affect timing, so use
the default mode for the latency and frame checks.

The [external sampler](../scripts/desktop-resources.py) waits 50 ms between
active snapshots. It follows parent IDs and checks process creation times.
On Linux it reads RSS and PSS for the desktop and its descendants, including bubblewrap
and the worker. The X server, compositor and observer are outside that tree.
RSS counts shared pages in each process. PSS divides them among the processes
sharing them. Snapshots are sequential and may miss brief peaks. Check the
reported collection time and keep the PID namespace and load consistent.

Peak RSS and peak PSS can occur at different times. The JSON retains the
process count and both memory readings at each peak. The comparison groups
RSS peaks by process count and reports median RSS and PSS from the same
snapshots. Check those groups when a short-lived process could have shared
pages with its parent. The regression test uses all runs regardless of
process count.

The [Windows sampler](../scripts/windows-resources.py) sums working set and
private commit across the desktop and descendants at each snapshot. Working
set includes resident shared pages in each process. Private commit can
include pages outside RAM. The sampler records both values and the number
of live processes at each independent peak. Neither value is Linux PSS.
The raw resource rows also split each peak and the loaded sample into
`desktop_*` and `children_*` fields in KiB. The two components come from
the same observation. Check the process count before attributing the
entire children component to a single worker. Independent process maxima
cannot be summed to reconstruct a simultaneous tree peak.
The desktop window manager, GPU allocations outside the tree and the
observer are outside the totals. Job limits and watchdogs remain active.
Current Windows x64 workers also use [AppContainers](windows.md#build-and-launch).

After the verified reopen, the desktop stays open for seven seconds without
scripted interaction. The sampler allows one second to settle and takes two
readings five seconds apart, suspending sampling in between. It requires the
same live processes at both readings and checks the interval against the
desktop trace. The desktop then closes the project and stays open for one
second. A surviving observed worker or missing desktop-only sample fails
the run.

| Metric | Scope |
| --- | --- |
| `peak_rss_kib`, `peak_pss_kib` | Highest observed sum of resident or proportional memory across the tree |
| `loaded_pss_kib` | Tree PSS at the start of the idle measurement |
| `closed_pss_kib` | Desktop PSS at the first sample at least 500 ms after close |
| `peak_working_set_kib`, `peak_private_kib` | Highest observed Windows tree working set and private commit |
| `loaded_private_kib`, `closed_private_kib` | Windows tree private commit at idle start and desktop alone at least 500 ms after close |
| `idle_cpu_percent` | Tree user and system CPU time divided by elapsed time, as a percentage of one logical CPU |

The same samples can also estimate CPU use inside the 60 active frame
intervals. `frame_cpu` records the change in total process-tree CPU ticks
and elapsed nanoseconds between the first and last samples fully inside
that window. At least three readings over 100 ms or more must have the same
desktop, initial worker and helper process identities and nondecreasing
counters. Otherwise the value is null. The comparison shows the number of
usable runs, median and median absolute deviation in percentage points of
one logical CPU. Multiple busy threads can exceed 100%. This rate is a
diagnostic, independent of host load and the idle CPU check. Different
frame intervals can cover different amounts of background analysis.

The report retains the clock frequency, elapsed nanoseconds and CPU ticks.
At 100 ticks per second, one tick in five seconds is about 0.2 percentage
points. A reading of zero means no observed tick increase. Closing the
project leaves the UI, graphics resources and allocator active. Retained
memory alone does not prove a leak.

## Regression rules

The [worker comparison rule](analysis-regressions.md#what-the-checks-mean)
also applies here. A median must exceed its allowance and at least 90% of
candidate/reference pairs must be slower or larger. Otherwise an over-limit
median produces a noise warning. The allowance is the largest of three
reference median absolute deviations, the relative allowance and the floor.

| Metric | Relative | Floor |
| --- | ---: | ---: |
| Startup | 15% | 15 ms |
| Listing and first code | 15% | 25 ms |
| Listing to first code | 25% | 1/60 s |
| Initial and reopened worker Open | 20% | 15 ms |
| Initial and reopened worker setup (version 2) | 20% | 2 ms |
| Cached navigation to visible result | 20% | 3 ms |
| Automatic analysis | 20% | 25 ms |
| Each search and project save | 20% | 10 ms |
| Project reopen | 15% | 20 ms |
| Project size | 10% | 16 KiB |
| UI callback p95 | 25% | 1 ms |
| Active frame interval p95 | 20% | 3 ms |
| Longest UI callback time per run | 25% | 5 ms |
| Longest active frame interval per run | 25% | 1/60 s |
| Each desktop memory measurement | 10% | 4 MiB |
| Idle CPU | 25% | 0.5 percentage points |

The wait for pseudocode is calculated within each launch before taking
the median. A faster listing can widen this gap even when pseudocode is
ready at the same time. A gap regression also requires a later
`first_code_ms` in at least 90% of all candidate/reference pairs. Otherwise
the runner labels the sustained gap increase `gap_only` and leaves the
exit status unchanged for this check. The first-code check still applies
independently. The gap includes time outside the decompiler.

A changed evidence hash, selection, search coverage or discovery status
fails even one round. Matching partial discovery can pass. Check accuracy
with the [differential corpus](analysis-performance.md#differential-comparison-with-ghidra).
The runner rejects incompatible fixtures, rounds, engine, renderer, viewport,
toolchain, recorded build flags, CPU, kernel and measurement code. It cannot
detect every host difference. Repeat a flagged pair in reverse order.

The table separately flags the proposed targets of 500 ms startup, 250 ms
to listing, 16 ms cached navigation, 100 ms per search, 1 s project reopen,
1/60 s active frame interval p95 and 1% idle CPU. These targets are advisory.
A stable workload can miss them. `target_hits` and `baseline_target_hits`
count rounds strictly below each target alongside the median result.
For frame pacing, a hit means the run's interval p95 met the budget.

### Replaying the archived Linux runs

The updated comparator replayed five latency comparisons (340 measured
launches across both fixtures) and three resource comparisons (160 launches).
These include the repeatability runs below and the
[scheduling comparisons](desktop-profiling.md#matched-launches). All eight
retained their passing status. The additional checks raised three noise
warnings in the serial scheduling comparison. The sample's median longest
interval rose from 20.35 to 62.86 ms, but only 77.8% of all pairs were
slower. The longest UI callback times also triggered warnings on both
fixtures. Neither paired scheduling comparison reproduced these warnings.
These are reanalyses of saved measurements on a shared host.

## Linux repeatability check on 2026-12-27

Four suites used the same clean release build at `f3f6923d491c` on a
shared Linux 6.18.64 x86-64 AMD EPYC 9V74 host with four logical CPUs
available, Rust 1.98.1 and GCC 14.2.0. A private X11 display used a
1364 × 920 viewport at scale 1 with Mesa 25.0.7 llvmpipe and two rendering
threads. Each suite had one warm-up and 15 measured rounds per fixture.
The order was resources, latency, latency, resources.

All 120 measured launches produced matching evidence for each fixture,
including both search results and the saved and restored function. The
sample had 14 known functions and the expanded input had 1,038. Discovery
reported partial results on both. The 38 regression checks passed with
one noise warning for peak summed RSS on the expanded fixture.
These results measure repeatability on this host. A speed comparison with
Ghidra requires matched inputs, settings and analysis quality.

### Latency

Each cell shows the **reference / repeat** medians in milliseconds unless
marked. The two latency suites contributed 60 launches.

| Measurement | Sample | Expanded |
| --- | ---: | ---: |
| First UI pass | 104.04 / 97.51 | 84.90 / 109.15 |
| First visible listing | 342.35 / 403.72 | 361.08 / 462.16 |
| Listing and first pseudocode | 373.56 / 441.82 | 394.45 / 516.84 |
| Initial worker Open | 146.16 / 165.84 | 156.89 / 221.54 |
| Cached navigation to visible result | 16.89 / 18.02 | 16.45 / 17.07 |
| Lookup and adoption (µs) | 13.00 / 10.00 | 12.00 / 13.00 |
| Automatic analysis | 407.15 / 396.73 | 3426.86 / 3525.86 |
| Function name search | 42.21 / 46.09 | 43.81 / 44.31 |
| Memory search | 27.33 / 30.70 | 54.48 / 57.80 |
| Save embedded project | 18.58 / 28.86 | 59.11 / 67.03 |
| Reopen to restored view | 245.97 / 246.38 | 273.29 / 273.34 |
| Worker Open during reopen | 189.97 / 182.75 | 198.03 / 181.13 |
| Project size (KiB) | 60.00 / 60.00 | 2288.00 / 2288.00 |
| UI callback p95 | 1.72 / 1.97 | 1.70 / 1.87 |
| Active frame interval p95 | 21.58 / 23.08 | 19.39 / 20.56 |

All 60 launches met the startup and project reopen goals. All 60 missed
the first listing goal. Dividing worker Open time by time to listing in
each run gave median shares of 40–49% across the fixtures and suites.
The expanded listing median rose 28%. Its repeat median of 462.16 ms
remained below the 524.78 ms limit, and only 80.9% of run pairs were
slower. A pass can still leave a large gap to the usability goal.

Both search medians stayed under 100 ms. Two name searches and two
memory searches reached or exceeded 100 ms. Of 60 cached navigations,
43 took at least 16 ms to reach a visible result. The lookup itself
took microseconds.

Of 3,600 active intervals, 2,461 started during analysis. Across the
whole sequence, 1,011 exceeded the frame budget. The
[follow-up profile](desktop-profiling.md#linux-measurements)
separates reply handling and rendering on the software renderer. Hardware
rendering still needs a separate measurement.

### Resources

The other 60 launches contributed 5,065 process-tree snapshots.
Values are **reference / repeat** medians in MiB unless marked.

| Measurement | Sample | Expanded |
| --- | ---: | ---: |
| Peak summed RSS | 203.68 / 154.04 | 171.48 / 219.42 |
| Peak summed PSS | 132.28 / 132.21 | 146.53 / 143.12 |
| Idle PSS with project open | 131.23 / 131.28 | 141.91 / 142.05 |
| Desktop PSS after close | 82.18 / 82.21 | 85.44 / 85.56 |
| Idle CPU (% of one logical CPU) | 0.00 / 0.00 | 0.00 / 0.00 |
| Mean time per snapshot (ms) | 19.63 / 17.18 | 19.81 / 17.63 |

Each idle window included four processes. The CPU counters recorded no
additional ticks at 100 Hz across 302.62 seconds of idle measurement.
For the expanded fixture, median peak RSS rose by 28.0% but only 119 of
225 pairs were higher (52.9%). This triggered a noise warning.

The number of runs peaking with five processes went from seven to eight,
moving the median between groups. For these runs, median peak RSS was
220.98 / 220.77 MiB. With four processes the figures were 169.27 / 166.96
MiB. Both groups had slightly lower medians in the repeat suite.

### Why record process counts at the peak?

An earlier pair at `5abac01cbb4a` used the same desktop executable.
Expanded-input peak RSS rose from 171.38 to 220.82 MiB, a 28.9% increase.
Only 147 of 225 pairs were higher (65.3%), so the check reported noise.
Peak PSS moved from 144.49 to 144.59 MiB.

Nine extra expanded runs recorded process counts during sampling. Eight
peaked with four processes at 163–172 MiB RSS. The other peak included a
fifth process and reached 220.7 MiB RSS with 121.7 MiB PSS at that snapshot.
This is consistent with shared pages being counted multiple times. Use
paired RSS and PSS readings from the same snapshot when investigating
this warning.
