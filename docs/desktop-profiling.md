# Profiling desktop latency on Windows and Linux

Use the [desktop profiler](../scripts/profile-desktop.py) to locate delays in
the first listing and in active frames. Use the [desktop regression runner](desktop-performance.md)
for decisions about regressions. Profiling adds work to each frame.

See the [Windows diagnostics](native-performance-results.md#separate-diagnostics)
for an application-only profile and a separate worker comparison, including
the difference in frame cadence between sessions.

## Record a profile

Start with a clean checkout on a quiet x86-64 machine. Follow the
[desktop prerequisites](desktop-performance.md#record-and-check) for
native Windows or Linux and keep the window in view throughout the run.
Use `python` on Windows if needed.

```sh
python3 -I -B scripts/profile-desktop.py --repeats 9
```

Use one round for a smoke test or up to 20 for measurement. Add
`--large` for the third fixture with 32 MiB of mapped data. Pass
`--format json` for a machine-readable summary. The command prints the path
to a new `target/desktop-profile/profile-*.json` with individual timings,
fixture identities, analysis evidence, build information and the summary.
It returns 2 on measurement failure. A successful run has no pass/fail
threshold for speed.

The command builds a separate locked release executable with the
`desktop-profile` feature. It includes the native scenario and enables the
profiling scopes already in eframe, egui and egui_glow. Only the event-loop
thread subscribes to the selected scopes. Use a dedicated `CARGO_TARGET_DIR`
if overriding the default `target/desktop-profile/build`. Shipped builds
leave these scopes disabled. Existing latency and resource reports remain
usable with their original [comparison command](desktop-performance.md#record-and-check).

For startup and application timings without the optional renderer dependencies,
use the same release features as the desktop regression runner.

```sh
python3 -I -B scripts/profile-desktop.py --application-only --large --repeats 9
```

Add `--staged DIRECTORY` to reuse a trusted executable from
[`--stage-build`](desktop-performance.md#record-and-check) without rebuilding.
This option checks the staged executable and measurement protocol. It
reports the staged commit and compiler even when profiling a different
revision from the one checked out.

This mode sets `application_only` in its report. It verifies the launch
timeline and splits each interval into discovery installation on the UI
thread (`discovery`), the rest of the UI callback (`other_ui`) and time
outside the callback (`outside_ui`). Buffer swaps, rendering, event-loop gaps and
hidden-window sleeps cannot be identified from these samples. Milestones
end at the UI callback. The mode omits swap-return times and overlap with
the first render. Keep the window visible.

The profiler uses the same launcher, clock, fixtures and trace checks as
the desktop regression runner. Its version 2 reports identify the native
compiler, display, host CPU usage during each launch, and process IDs for
the initial and replacement workers. Windows also records the worker's
own Open time and image ownership. Linux keeps the desktop trace directory
out of the worker sandbox.

The [workload](desktop-performance.md#workload) runs one warm-up and then
launches a fresh desktop on each generated fixture per round. It checks the
visible selection, cache reuse, both searches, analysis and project restore.
The profiler checks the initial worker identity and the order of request
and rendering spans. Missing, dropped, ambiguous or out-of-order timings
fail the run. Keep the display, renderer, power settings and load comparable.
The report records selected graphics settings but cannot verify the entire
environment.

## Reading the first listing

For each launch, `listing_parts_us` partitions process launch through the
completed UI pass with the selected instruction visible. The parts add up
to `listing_ms` after rounding to microseconds. The summary reports separate
medians, which generally do not add up to the median total.

`first_ui_us` measures the start of the first application callback to the
first UI marker. `open_adopted_before_draw` records whether ordinary Open
adoption completed before that callback started. A preloaded Open can
already be available when eframe attaches the native window. The
`open_queued_before_first_us` diagnostic is the portion of `open_wait`
before the first UI marker, even if the Open was adopted before drawing.

`graph_adopted_during_launch` marks an initial Graph reply accepted after
layout in the first UI pass. The profiler checks the reader completed
before the mark and that adoption finished within that pass. Listing indexes
and geometry are still prepared asynchronously. The summary totals the
marks in `graphs_adopted_during_launch`.

For a full cache hit, `cached_redraw` marks an extra layout pass granted
by egui. The profiler checks that the requested and shown function match
and that a fresh UI callback ran before the cached switch completed. The
summary counts these cases as `cached_redraws`. A short UI-pass time can
still precede a much later buffer swap.

| Part | Boundaries |
| --- | --- |
| `before_worker` | Process launch through the start of the worker setup job. Window initialization may continue afterward. |
| `worker_start` | Protect the file, spawn the worker and establish the client channels |
| `open_dispatch` | Time from client readiness to submission of Open |
| `graph_dispatch` | End of Open adoption to the initial Graph request |
| `*_round_trip` | Request submission through the start of the complete reply scan, including client queuing, worker processing, transport and scheduling |
| `*_reader` | Reply scan through parsing and validation on the reader thread |
| `*_wait` | End of reader validation to start of adoption on the UI thread |
| `*_adopt` | Time inside the desktop reply handler |
| `after_graph` | End of Graph reply handling through the first usable listing pass, including asynchronous graph preparation and layout |

The initial worker and the replacement worker can reuse request IDs. The
profiler uses just the launch interval and checks the worker ID on the
reply reader. A round trip includes time outside the engine.

The initial frame and the Open request can overlap. `open_during_first_render_us`
measures the overlap of the Open round trip with the time between the end of
the first UI pass and its buffer swap return. It is already included in the
launch timeline. With an early Open, a checked worker reply can wait for
the native window. `open_queued_before_first_us` counts the portion of
`open_wait` before the first completed UI pass. It cannot exceed the time
between reader validation and the start of reply adoption.

## Reading the renderer

With renderer scopes enabled, the first UI pass, listing, first pseudocode
and cached navigation each have two measurement boundaries.
`milestones` gives medians for both. The first is the completed UI
pass used by the regression runner. The second includes the remaining time
through the matching call to swap buffers. The first three start at process
launch. Cached navigation starts at the request. The initial native window
can still be hidden during setup. The profiler rejects an eframe hidden or
minimized sleep in a measured listing, code, cached result or active frame.

Each run has 60 consecutive intervals. `frame_parts_us` stores one row per
interval, with the column names in `frame_parts`. The interval begins after
one UI pass and ends after the next. For that reason the rendering work
belongs to the earlier pass and the UI work to the later one.

| Part | Scope |
| --- | --- |
| `tessellate` | egui converts shapes to triangles |
| `paint` | Glow updates textures and submits drawing commands |
| `swap` | Native pre-present notification and buffer swap |
| `between_frames` | Time between consecutive native frame handlers, including event-loop scheduling |
| `ui` | Application UI callbacks, including extra layout passes |
| `other` | Remaining time, including framework work and scenario bookkeeping |

Both modes count attempts to install discovery results and worker
requests dispatched before rendering, from the first active frame through
analysis completion. `discovery_install_attempts` includes initial setup
and retries under cache pressure. `early_dispatches` counts only requests
sent by the extra nonblocking check after drawing the UI. These can include
visible listing work. `early_discovery_batches` counts the subset that sent
another discovery batch. Older executables without that marker report zero.
Both counters exclude work sent by the scheduler at the start of a pass.

Each run's `discovery_progress_per_request` lists the number of validated
progress messages per discovery request during analysis. The profiler
joins reader events by worker and request, excluding the terminal reply.
The summary totals these as `discovery_progress` and `discovery_requests`.
Each intermediate message passes through the bounded reply queue.
Quick batches now report at most four intermediate checkpoints plus phase
boundaries. A slow batch may produce more updates. Compare final coverage
and analysis hashes across builds, since the number of progress messages
can vary even when the same instructions are examined.

The frame summary pools all active intervals across runs. It reports the
nearest-rank p95 and the share of total interval time for each part.
`over_budget_share_percent` uses only intervals longer than 1/60 second.
It is null if none exceeded the budget. The regular runner gates the
**median of the per-run p95s**, so its value can differ from the pooled p95.

The last column breaks down the single longest interval for each fixture.
All components come from that same interval and sum to its duration.
`slowest_interval` gives its one-based round and interval, whether analysis
was active at the start, and each component in `parts_ms`. For example, in
the archived candidate profile at `19d5ba229fba`, expanded round 8,
interval 13 took 134.482 ms. Swap accounted for 86.803 ms and the UI
callbacks took 19.743 ms. This explains one observed delay. Use the
[desktop comparison](desktop-performance.md#regression-rules) to check
whether a slowdown recurs across launches.

The `during_analysis` summary uses the first `analysis_frames` rows of each
run's `frames_us` and `frame_parts_us`. Each of these intervals
started while analysis was running. The count depends on the speed of both
analysis and rendering. Keep this subset separate from the fixed 60-interval
regression check.

All spans measure elapsed time on the host. Swap can include driver work,
pending rendering and synchronization. Draw submission can return before
rendering is complete. Neither boundary measures GPU execution time or
the moment pixels reach a physical display. A software-rendered profile
needs a separate hardware run before drawing conclusions about a GPU.

## Linux measurements

The measurements ran on December 27 and 28, 2026. The reference was
`8c7e58ca0af7` and the candidate was `19d5ba229fba`.
This shared Linux 6.18.64 x86-64 host reported an AMD EPYC 9V74 and four
logical CPUs available to Rust. The builds used Rust 1.98.1 and GCC 14.2.
The X11 display ran at 60 Hz. The application used a 1364 × 920 viewport
at scale 1 and Mesa 25.0.7 llvmpipe with two rendering threads.

The [standard workload](desktop-performance.md#workload) used the same
GCC fixture bytes, engine fingerprint and checked results in both builds.
Discovery was partial on both fixtures, with 14 known functions in the
sample and 1,038 on the expanded input. The measurements establish timing
and repeatability for this workflow. They cannot establish full analysis
accuracy or speed relative to Ghidra.

### Matched launches

The first series used 20 pairs of fresh launches per fixture. The first
build alternated every round, with opposite orders for the two fixtures. Each
build had one uncounted warm-up. Both used the standard
`capture,performance` release build without the additional renderer scopes.

Each time is a median in milliseconds. The p95 rows use the median of
the per-run p95s. The last two rows count launches.

| Measurement | Sample before | Sample after | Expanded before | Expanded after |
| --- | ---: | ---: | ---: | ---: |
| First UI pass | 77.83 | 79.39 | 82.46 | 79.54 |
| Initial Open through adoption | 122.02 | 126.25 | 135.32 | 154.03 |
| First usable listing | 308.71 | 239.92 | 311.63 | 273.81 |
| Listing and first pseudocode | 336.66 | 269.69 | 356.28 | 311.47 |
| Cached navigation | 15.26 | 16.02 | 16.17 | 16.39 |
| Reopen | 184.99 | 194.58 | 198.10 | 197.31 |
| UI callback p95 | 1.20 | 1.38 | 1.51 | 1.50 |
| Active frame interval p95 | 16.67 | 17.70 | 18.52 | 18.76 |
| Listing under 250 ms | 0/20 | 12/20 | 1/20 | 5/20 |
| Faster listing in pair | 1/20 | 19/20 | 4/20 | 16/20 |

The median saving within a pair was 57.90 ms on the sample and 50.07 ms
on the expanded input. It was positive for each fixture in each launch
order. All 28 latency and size checks passed without a noise warning.
The larger fixture still missed the listing target in most runs, and the
frame interval p95 exceeded the 60 Hz budget on both. Both median cached
navigations were slightly above 16 ms.

The initial Open took longer from submission to adoption on both inputs.
It started earlier and overlapped desktop startup. The listing improvement
comes from scheduling. Both builds use the same engine code.

Host conditions matter. A separate standard comparison ran 15 rounds of
the reference, then 15 of the candidate. Listing medians were 282.23 to
261.56 ms on the sample and 301.28 to 270.88 ms on the expanded fixture.
All 28 checks passed, with noise warnings on the sample for startup, project
reopen, the Open request during reopen, and the frame interval p95. The
first paired series did not reproduce those warnings.

### Repeating the comparison in reverse order

The sample had more intervals over budget during analysis in the first
series. To check that result, the same builds ran for another 20 pairs per
fixture, switching which build went first in each round. All 28 checks
passed again. The repeat raised one noise warning for saving the sample
project, with a median of 15.42 ms before and 30.67 ms after. The candidate
took longer in 66.75% of all 400 reference and candidate combinations,
below the 90% required by the [regression rule](desktop-performance.md#regression-rules).

The table shows the reference and candidate side by side. Faster listings
count the pairs where the candidate finished first. Times are in ms.
Frame p95 uses the median of the per-run percentiles. Analysis p95 pools
just the intervals that began during automatic analysis. The last column
counts how many of those exceeded 1/60 second.

| Fixture | Series | Faster listings | Median listing | Frame p95 | Analysis p95 | Over budget during analysis |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Sample | First | 19/20 | 308.71 → 239.92 | 16.67 → 17.70 | 17.29 → 20.42 | 34/440 → 74/440 |
| Sample | Reversed | 15/20 | 321.17 → 324.34 | 19.05 → 20.22 | 24.44 → 21.50 | 103/443 → 70/444 |
| Expanded | First | 16/20 | 311.63 → 273.81 | 18.52 → 18.76 | 19.95 → 20.25 | 189/1,200 → 223/1,200 |
| Expanded | Reversed | 14/20 | 366.04 → 292.71 | 20.64 → 21.26 | 22.02 → 22.69 | 245/1,200 → 231/1,200 |

On the sample, the direction of the analysis-only change reversed. The
median frame p95 for the full 60 intervals increased in all four comparisons.
None met the sustained regression rule. The sample's median listing was
slightly slower in the repeat, even though 15 of its 20 pairs were faster.
Differences within pairs and differences between two medians can disagree.

Across both series the candidate reached the listing first in **64 of 80
pairs**. The pooled medians went from 315.04 to 263.27 ms on the sample
and 348.97 to 289.61 ms on the expanded fixture. Only 15 of 40 sample
launches and 8 of 40 expanded launches met the 250 ms target. Treat these
pooled values as descriptive. Each series had its own regression check.

### What changed before the first listing

Previously the desktop waited for a UI pass to send Open after the worker
was ready. The startup job now sends the request as soon as it has retained
the input and established the client. The UI still accepts the worker and
its pending request together, checks its epoch and uses the original
dispatch time for the deadline.

The first graph also needs the program's cache context. The desktop checks
once for a ready context after laying out the first analysis prompt. If it
is ready, the normal queue can send Graph before painting. Slower jobs
continue in the background and use the usual polling path.

To separate the two changes, three builds ran in all six possible orders
twice per fixture. Each cell shows the sample and expanded medians across
12 launches per build. The intermediate build was `a2b5114be7d6`.

| Measurement | Reference | Earlier Open only | Both changes |
| --- | ---: | ---: | ---: |
| Worker ready to Open (µs) | 39,112.5 / 37,118.0 | 9.5 / 12.0 | 9.0 / 11.0 |
| Open adoption end to Graph (ms) | 19.98 / 19.26 | 20.41 / 21.16 | 8.69 / 8.57 |
| First listing (ms) | 281.43 / 273.39 | 244.43 / 254.29 | 225.86 / 224.35 |

With both changes, the listing arrived sooner than on the reference in
10 of 12 sample rounds and 11 of 12 expanded rounds.

In 15 extra isolated Open replays per fixture on the reference, the median
share inside `Program::from_image` was 99.6% for the sample and 95.2% for
the expanded input. Median worker Open times were 95.70 and 114.95 ms. These replays
used the same fixture hashes, the bound input, default debug information,
resource limits and an isolated bubblewrap filesystem. An internal
temporary directory held the worker trace until the worker exited.
These worker-only numbers exclude the desktop and cannot be subtracted
from a different run's round trip.

### Where the remaining time went

The diagnostic builds were `fc44b9a7319e` and `19d5ba229fba`, with 15
launches per fixture and build. Open overlapped the first render in all
30 candidate launches and none of the reference launches. The candidate
medians were 31.34 ms of overlap for the sample and 32.04 ms for the
expanded input.

The following figures come from the candidate profile. The first six rows
are independent medians in milliseconds. Each frame share is a percentage
of all measured interval time for that fixture.

| Measurement | Sample | Expanded |
| --- | ---: | ---: |
| Open round trip | 127.69 | 147.69 |
| Wait to adopt Open | 4.45 | 4.11 |
| Graph round trip | 1.09 | 0.99 |
| Wait to adopt Graph | 11.63 | 12.29 |
| Cached navigation to UI pass | 16.76 | 17.64 |
| Cached navigation through buffer swap | 30.57 | 31.87 |
| Tessellation | 2.1% | 1.8% |
| Paint commands and textures | 8.5% | 8.8% |
| Buffer swap | 74.0% | 74.3% |
| Between native frames | 0.9% | 0.8% |
| App UI callbacks | 7.2% | 7.0% |
| Other | 7.4% | 7.2% |

Across the 900 active intervals per fixture, 230 sample and 232 expanded
intervals exceeded 1/60 second. In those slower intervals, swap accounted
for 69.5% and 72.1% of elapsed time. The matched launch results above
support a quicker first listing. They provide no evidence of a sustained
improvement in frame pacing.

### Software rendering thread count

An additional experiment ran the candidate with one, two and four llvmpipe
threads. Each fixture ran once in each of the six possible orders, with
a warm-up per setting on the sample. Each setting therefore has six
launches and 360 active intervals per fixture. Only `LP_NUM_THREADS`
varied. The swap column pools the intervals. The frame p95 column uses
the median of the six per-run p95s.

| Fixture | Threads | Median swap (ms) | Frame p95 (ms) | Intervals over budget |
| --- | ---: | ---: | ---: | ---: |
| Sample | 1 | 18.65 | 29.88 | 360/360 |
| Sample | 2 | 10.73 | 17.52 | 44/360 |
| Sample | 4 | 6.41 | 12.53 | 8/360 |
| Expanded | 1 | 20.53 | 36.12 | 360/360 |
| Expanded | 2 | 11.40 | 19.77 | 80/360 |
| Expanded | 4 | 6.62 | 14.75 | 11/360 |

To check whether the extra profiling work affected this result, the
ordinary `capture,performance` candidate ran ten more pairs per fixture,
alternating two and four threads. The executable was identical across
settings. Times are medians in ms. Analysis includes string scanning and
automatic function discovery.

| Fixture | Threads | First listing | Cached navigation | Frame p95 | Intervals over budget | Analysis |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Sample | 2 | 325.56 | 14.36 | 21.66 | 98/600 | 320.2 |
| Sample | 4 | 262.49 | 12.18 | 12.72 | 7/600 | 221.9 |
| Expanded | 2 | 309.32 | 16.23 | 19.89 | 122/600 | 3,132.3 |
| Expanded | 4 | 310.92 | 11.46 | 11.84 | 14/600 | 2,131.2 |

Four threads lowered the frame p95 in 18 of 20 pairs and improved cached
navigation in all 20. The first listing was faster in only 10 pairs.
Some intervals still exceeded the budget. These results apply to this
llvmpipe host. The application leaves driver defaults unchanged.

For an existing software-rendered session, try a single run with
`LP_NUM_THREADS=4 python3 -I -B scripts/profile-desktop.py --repeats 9`.
Keep the setting fixed for regression checks. The regular runner rejects
comparisons across different thread settings. Test separately on hardware
before changing how the desktop draws frames.

### Memory and idle CPU

Ten more pairs per fixture used the normal
[resource sampler](desktop-performance.md#desktop-memory-and-idle-cpu)
with two llvmpipe threads. The table shows medians across fresh launches.
Each peak covers the desktop and its worker processes. Resident set size
(RSS) counts shared pages in every process. Proportional set size (PSS)
apportions shared pages among the processes using them.

| Measurement | Sample before | Sample after | Expanded before | Expanded after |
| --- | ---: | ---: | ---: | ---: |
| Peak RSS (MiB) | 157.06 | 178.75 | 224.46 | 220.23 |
| Peak PSS (MiB) | 133.08 | 131.86 | 146.71 | 144.91 |
| Loaded PSS (MiB) | 131.97 | 131.22 | 142.35 | 142.14 |
| PSS after close (MiB) | 83.21 | 82.07 | 86.13 | 85.65 |
| Idle CPU (%) | 0.00 | 0.00 | 0.00 | 0.00 |

All ten checks passed. Sample peak RSS raised a noise warning. It was
higher in 35% of all reference and candidate combinations. Five processes
were present at the RSS peak in three reference and five candidate runs.
Comparing four-process peaks, median RSS fell from 155.71 to 152.89 MiB.
At five processes it fell from 209.01 to 204.88 MiB. The change in the
mix of snapshots explains why the overall median rose while both groups
had lower medians.

After close, the desktop still owns its UI, graphics and allocator state.
No worker remained in the measured process tree. All 40 idle readings
showed no tick increase. At 100 ticks per second over five seconds, one
tick would register about 0.2% of one logical CPU.

## Compare engine image loading

### Production client on Windows and Linux

The [worker profiler](../scripts/profile-engine.py) can use the
[worker-profile example](../tests/fixtures/worker_profile.rs) as a fixed
client of two trusted, instrumented desktop executables. No display is
needed. Build the example on the same host with the locked toolchain.
The executables can be the copies from the
[alternating desktop comparison](desktop-performance.md#alternate-two-local-builds).

```powershell
cargo +1.98.1 build --release --locked --features performance --example worker-profile --target x86_64-pc-windows-msvc
$client = 'target/x86_64-pc-windows-msvc/release/examples/worker-profile.exe'
python -I -B scripts/profile-engine.py target/before/ghidra-rust.exe target/after/ghidra-rust.exe --client $client --large --repeats 9
```

On Linux omit the target argument and use `target/release/examples/worker-profile`
and the corresponding desktop executables without the `.exe` suffix.
Use a private target directory if overriding `CARGO_TARGET_DIR`. Use the same
client for both builds and keep the full JSON report. Windows requires
`--client` so the production launcher puts the worker into a private job
before it runs. Linux retains the normal bubblewrap isolation and reaper.

Every fresh client holds the generated fixture open, requests Open, Graph
and Decompile at the same exported function, verifies the retained snapshot
and reaps the worker. The digest covers all three client-decoded replies,
including the temporary fixture path. Compare within one run. A changed
reply or unstable image ownership within a build fails the comparison,
including the warm-up. The report contains each measurement, the median
and median absolute deviation. It also records host CPU usage over the
whole driver launch, including verification and shutdown.

For a compatibility check, stage both revisions with `--with-hot-paths`
and supply `--client target/after/worker-profile.exe` together with
`--compat-client target/before/worker-profile.exe`. After timing, the
second client opens the very same file with each worker. All four
combinations must agree on the full reply digest. The extra checks stay
out of the timing distributions. Separate invocations recreate the input
and can differ in both path and file identity even with identical bytes.

Current Windows x64 workers use an AppContainer and the embedded registry.
They do not receive the host's `GHIDRA_RUST_PERF_DIR`. Host timing spans
remain available. Historical worker trace and language staging comparisons
below require the corresponding earlier builds. Do not mix their worker
executables with a current controller.

To isolate the effect of a Windows launcher's temporary language directory,
pass the **same candidate worker path twice** with both clients and add
`--pair-clients`. This separate run alternates the compatibility client
and current client, in that order in the report. Verify the worker digest,
the reply digest and the registry bytes for both groups. A launcher without
a directory should report zero registry bytes. Check the worker's own
engine and registry times to distinguish initialization from changes in
launcher setup, transport and parsing.

- `worker_start` measures the client's input protection, process creation
  and channel setup. `worker_spawn` is the process creation portion.
- `open_to_reader`, `graph_to_reader` and `decompile_to_reader` measure
  dispatch through the end of each reply's validation on the reader thread.
  They exclude the polling delay before the driver sees the validated reply.
- On Windows, the worker's own trace also supplies Open, engine setup,
  scan-copy time and retained image payloads. Compare
  `open_engine_and_registry` to include preparing processor descriptions
  as well as initializing the engine. The scan-copy time includes any
  temporary expansion during Open. For the generated PE cases, the
  report also isolates reading, metadata and hashing, PE parsing,
  inventory construction, symbol names, JSON encoding, pipe writes and
  client parsing. It checks the encoded and received frame lengths,
  including the newline. These intervals can overlap and use separate
  process clocks. Client parsing always measures the chosen fixed client.
  On Linux, use the separate
  trace-enabled bubblewrap run below to see those internal phases.

### Trace-enabled Linux worker

Build each revision on the same Linux x86-64 host with the command below.
Keep the reference executable outside the build directory before building
the candidate. Use the desktop binary, which initializes worker tracing.
The comparison does not need a display.

```sh
cargo +1.98.1 build --release --locked --features performance --bin ghidra-rust
python3 -I -B scripts/profile-engine.py /path/to/reference /path/to/candidate --repeats 20
```

Add `--large` for the optional mapped 32 MiB input or `--scale` for that
input and both sparse and dense 8 MiB layouts. The same generated
inputs are available in the [native desktop workload](desktop-performance.md#workload).

Use only trusted builds. Each launch runs a fresh worker in bubblewrap with
a generated fixture bound read-only and a disposable trace directory. The
profiling command uses bubblewrap's `--as-pid-1` so the worker's CPU time
is included when the launcher waits for it. The production launcher keeps
its own PID namespace reaper. The benchmark sends Open, Graph and Decompile for the same input and function.
The first pair warms the OS caches. The remaining pairs alternate launch
order. The script rejects incomplete traces, unsuccessful replies and any
byte difference in the three replies within a fixture. JSON includes hashes,
individual timings and medians in reference then candidate order.

Compare the inclusive `open` times. They include file reads, validation,
hashing, engine setup and symbol processing. The `open_engine_image` span
covers the engine call. The candidate also measures `open_language_registry`
inside Open. Neither worker timing includes GUI startup, process creation,
transport or rendering. The separate `process_tree_cpu` metric sums user and
system CPU time for the whole child run, including bubblewrap, all three
requests, tracing and exit. It uses Linux child resource accounting and
excludes the Python host. Use the desktop runner to check the visible result.

### Immutable image payloads

The new profiler reports `worker_image_payloads` for instrumented workers
that emit ownership markers. An older worker without those markers gets
`null`. On Windows the native desktop runner collects the same fields
separately for the initial worker and the worker that reopened the project.

| Field | Logical image payload at Open |
| --- | --- |
| `scan_bytes` | Complete logical length of the immutable snapshot used for bytes, scanning and discovery |
| `staged_bytes` | Snapshot data held while constructing the engine |
| `retained_snapshot_bytes` | Snapshot data held upon returning from Open |
| `loader_bytes` | Pinned engine's initialized object load image |
| `builder_bytes` | Original vector kept by the engine builder, or zero once released |
| `duplicate_bytes` | Payload beyond one image, calculated as retained snapshot plus builder bytes |

The pinned engine's `ObjectArchitecture::build_loader` copies the input
vector. The worker releases the builder after verifying the language,
loader and translator. It never reinitializes that architecture or restores
engine XML. Reopening or restarting constructs a fresh worker and checks
the file identity and digest again. Review ownership at each engine update.
The scan snapshot and loader must remain independent of subsequent file
changes. All three full copies can coexist during initialization on dense
inputs. Logical byte counts exclude vector slack, indexes and allocator
overhead. Use the
[tree sampler](desktop-performance.md#desktop-memory-and-idle-cpu) for
observed process memory.

For an input of at least 1 MiB, the worker can omit whole 16 KiB blocks
verified to contain only zeros. The last short block is checked in full.
It keeps this representation only when the remaining payload is at most
one quarter of the original. With debug recovery enabled, embedded
DWARF or a possible companion keeps the original contiguous snapshot
so lazy debug lookups share the same certified allocation. Byte and
memory-search ranges come from that snapshot. Parsers requiring a
contiguous slice can temporarily
materialize one complete image, shared until the end of the request.
The loader still holds its own copy. A compact snapshot therefore does
not imply that peak memory falls by the same amount as retained bytes.
Earlier builds without these markers count the full scan length as both
staged and retained.

### Native processor descriptions

Native Linux and Windows builds use the pinned engine's public API to expand
the supported SLEIGH descriptions once during the
build. The build writes zlib versions to Cargo's output directory, checks
that the engine decodes each one to exactly the original bytes, and embeds
them alongside the original XZ versions. An engine update must pass these
checks again. The instruction definitions, ABI specifications, engine
revision and project cache format are unchanged.

On the first Open in a bound Linux worker, the worker creates a mode 0700
directory in its existing private tmpfs. It writes only build-supplied files,
checks their contents and language IDs through the engine's directory API,
and installs the registry for that worker. The trace value for
`open_language_registry` is the total file payload in bytes. Zero indicates
a fallback to the original registry. The directory must remain available for
lazy reads. It disappears with the sandbox, including on abrupt worker exit.
No path from a project or analyzed image is used to select language files.

This trades additional build work, executable size and per-worker tmpfs
space. The data is private to each worker. There is no persistent cache or
new host mount.

Windows x64 now uses the embedded registry in the AppContainer. It skips
the language staging described below, so earlier staging measurements
do not describe current x64 launches.

On Windows builds with language staging, the launcher pins a fresh local temporary directory and
its ancestors until the worker exits. Only the three pipe handles are
inherited. Each worker's private environment block includes a random
directory name under its temporary root. The worker rejects reparse
points and unexpected entries, creates files exclusively and holds
them against replacement with delete-on-close handles.

On each bound Open, the Windows worker uses the validated target to
select four bundled files. These are the language index, SLEIGH
description, processor specification and compiler specification. It
checks the bytes through the engine and requires the same full language
and compiler IDs as the embedded registry. The temporary registry is
active only during engine construction. The previous registry is restored
and the files close even if initialization fails. Another Open can select
a different target. If staging or verification fails, the worker keeps
the embedded registry. The `open_language_registry` span reports the
staged payload separately from `open_engine_image`.

When a job is killed, the files close before the launcher releases the
directory. Neither side recursively deletes a tree by name. No analyzed
bytes are written there. Direct in-process analysis keeps the
embedded registry on either platform.

### Cold worker measurements

These measurements compare the performance branch at `0e23d61` with the
repacked registry, on a shared Linux x86-64 host with Rust 1.98.1. Both builds
included `performance`. The runner above used 30 measured pairs per fixture.
The table shows medians in milliseconds. The CPU column covers the entire
child run. Each pair produced identical Open, Graph and Decompile replies.

| Fixture | Build | Worker Open | Engine call | Registry setup | Child CPU |
| --- | --- | ---: | ---: | ---: | ---: |
| Sample | Reference | 261.06 | 259.67 | — | 307.30 |
| Sample | Repacked | 174.41 | 163.17 | 11.65 | 200.06 |
| Expanded | Reference | 167.60 | 159.70 | — | 198.41 |
| Expanded | Repacked | 117.18 | 102.90 | 5.49 | 137.74 |

Open finished sooner in 21 of 30 sample pairs and 26 of 30 expanded pairs.
The median paired reductions were 42.8 and 55.8 ms. An earlier 20-pair
series using the ordinary bubblewrap reaper had mixed results. Sample
Open fell from 266.55 to 158.87 ms and expanded Open rose from 197.57 to
225.45 ms. Individual opens on this host sometimes exceeded one second.
Compare the builds within each fixture and series. The absolute values
are sensitive to scheduling and should not serve as portable thresholds.

In a separate 10-pair run, the median proportional set size of the worker
process tree just after Open increased by 2,548 KiB on the sample and
2,532 KiB on the expanded fixture. The private tmpfs also held 2,338,301
bytes of files per worker, excluding filesystem overhead. After removing
debug information with GNU strip, the profiling executable grew from
40,026,624 to 42,022,112 bytes.

Two additional series of 16 paired native launches per input used Xvfb
and software rendering with two llvmpipe threads. These times start at
trace initialization and end at the first listing or pseudocode UI pass.
They exclude process launch before tracing and physical display time.
Each series warmed both builds and alternated launch order.

| Fixture | Series | Listing reference → repacked (ms) | Pseudocode reference → repacked (ms) |
| --- | --- | ---: | ---: |
| Sample | 1 | 550.79 → 697.55 | 640.85 → 810.53 |
| Sample | 2 | 541.83 → 411.66 | 667.81 → 548.48 |
| Expanded | 1 | 659.65 → 576.26 | 757.13 → 718.54 |
| Expanded | 2 | 466.15 → 477.06 | 536.58 → 592.99 |

The first listing arrived sooner in 16 of 32 sample pairs and 12 of 32
expanded pairs. These desktop runs do not demonstrate a consistent
improvement in visible latency. Recheck on a quiet machine with hardware
rendering before drawing conclusions about interactive startup.

### Large snapshots in development builds

Private main already optimizes the existing `sha2` dependency in debug builds. In three local
checks using the debug artifacts and the same 64 MiB buffer, computing the
image digest alone took 2.82–3.86 seconds with the default debug settings
and 46–68 ms with the override. This isolates the digest cost from the
worker's three-second deadline in the large DWARF fixture tests. Release
builds already optimize hashing. The digest, snapshot checks and time
limits are unchanged.
