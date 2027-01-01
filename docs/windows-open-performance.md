# Windows Open, memory and throughput

The [earlier Windows series](native-performance-results.md) recorded a
longer initial Open even when a listing appeared earlier. Open measures
dispatch through desktop adoption. Dispatch can happen during graphics
initialization. In that case part of Open can be time spent waiting for
the first UI poll. This run splits Open at reader validation, adoption
start and adoption end. The listing and first pseudocode measurements
start at process launch.

These are fresh native Windows x64 pairs. The reference is `9fceaee`,
which adds benchmark scripts and an opt-in test module to `11c14e3`.
The candidate is `8c5b91a`. Both use Rust 1.98.1 locked release builds
with `capture,performance` for the desktop and worker measurements.
The reference's hot path test module was replaced with the candidate's
module in a temporary archive after building the reference desktop and
driver. No production sources were overlaid. The two historical revisions
and the power change in the earlier report belong to a separate series.
No Linux or cloud results are included here.

The host used an AMD Ryzen 9 8945HS with Radeon 780M Graphics, Windows
build 26300 and MSVC x64 14.51.36231. The launcher, worker and bounded
workload series started and ended on AC power with the Balanced plan.
Other activity on the machine can affect results. The size labels refer
to generated data added to a small PE. The small input was 2,560 bytes.
Both 8 MiB cases have the same file length. The dense one uses a
deterministic byte sequence in place of most of the zero padding.
The generated PEs were analyzed without executing them.

Arrows show reference and candidate medians. In timing tables with
parentheses, the count is the number of faster candidate runs in nine
alternating pairs. Each component is summarized separately. The median
of a sum can differ from the sum of the medians.

## Windows engine preparation

The first Windows experiment installed all 40 bundled language files
for each new analysis worker. In three pairs on the sparse 8 MiB PE, median dispatch
to reader validation rose from 171.1 to 316.0 ms in `007f210`. Preparing
the registry alone took 154.6 ms. Preparation plus engine construction
took longer across all five inputs. Both clients produced matching
Open, Graph and Decompile reply digests with both workers.

An exploratory diagnostic used a stripped 3,072-byte x64 PE built from
the repository's indirect-call fixture. In fresh processes it timed
preparation and the pinned engine's `Program::from_image`. Nine rounds
after warm-up reversed the order of the five variants on alternate
rounds. Median times were 126.5 ms with the embedded registry, 149.5 ms
with four XZ-backed files, 108.2 ms with four files using zlib for the
SLEIGH data, 127.2 ms with all language indexes and the three required
files, and 266.2 ms with all 40 files. The diagnostic linked with an
MSVC LNK4098 runtime-library warning, omitted process startup and
returned no engine functions. It served only to select a smaller
resource set to test with the production client.

The next test kept the worker executable fixed and changed only the
production launcher and reader. The older launcher supplied no temporary
directory. The worker attempted setup, then used its embedded registry.
The current launcher supplied a pinned directory for the selected language
index, SLEIGH data, processor spec and compiler spec. Those four files
totaled 522,289 bytes for the x64 Windows target. Both launchers produced
the same complete Open, Graph and Decompile replies on every input.

| Worker stage (ms) | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Worker launch | 41.12 → 43.08 (2) | 45.48 → 46.12 (5) | 43.56 → 41.41 (6) | 46.44 → 43.81 (5) | 50.78 → 48.37 (5) |
| Registry | 0.88 → 25.60 (0) | 0.83 → 27.32 (0) | 0.90 → 25.93 (0) | 0.93 → 23.03 (0) | 0.85 → 27.04 (0) |
| Engine | 116.52 → 88.38 (9) | 137.96 → 97.57 (9) | 127.85 → 105.08 (8) | 127.19 → 87.03 (9) | 139.04 → 96.16 (9) |
| Registry and engine | 117.61 → 113.04 (7) | 138.75 → 128.61 (7) | 128.91 → 131.80 (6) | 128.11 → 112.31 (9) | 139.89 → 120.24 (8) |
| Dispatch to reader | 218.63 → 213.77 (4) | 256.07 → 255.89 (6) | 250.94 → 260.82 (6) | 258.01 → 233.02 (8) | 301.57 → 277.32 (6) |
| Worker launch and Open | 257.16 → 254.00 (6) | 302.96 → 304.04 (5) | 294.50 → 278.39 (7) | 306.26 → 281.17 (8) | 353.78 → 326.08 (6) |

Engine construction alone took less time in 44 of 45 pairs.
Including registry cost, the candidate was faster in 37 of 45 pairs.
The sparse 8 MiB case had a higher median combined time despite six
faster pairs. Launch plus Open also had a higher median at 2 MiB.
File creation costs can vary across Windows installations.

## Native desktop

The native renderer was the AMD Radeon 780M at scale 2.0. Windows reported AC power and
the Balanced plan before and after the timing run. The machine was busy. Median total
host CPU use during launches ranged from 47% to 53% across the fixture
and build combinations. These times include other scheduling activity.
Both builds had one uncounted warm-up. Within each pair the same physical
file was opened by both builds. The first build alternated across rounds
and adjacent fixtures.

Initial Open finished sooner in 44 of 45 pairs. The candidate adopted all
45 replies before the window handoff. Reader validation finished sooner in
30 pairs. The wait between validation and adoption fell in every pair.
On the sparse 8 MiB case that wait went from 124.88 to 5.12 ms, while
dispatch to reader went from 348.79 to 330.05 ms. Adoption itself took
slightly longer. This explains much of the measured difference without
attributing the entire change to engine speed.

The usable listing arrived sooner in 24 pairs and pseudocode in 27.
On the 32 MiB case their medians rose by 55.19 and 29.03 ms respectively.
None of the median listing times met the 250 ms target. The test supports
earlier reply adoption, with mixed evidence for earlier visible results.

| Initial launch (ms) | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Open before handoff (count) | 0 → 9 | 0 → 9 | 0 → 9 | 0 → 9 | 0 → 9 |
| Worker launch | 67.93 → 65.92 (5) | 71.28 → 75.02 (4) | 70.94 → 72.44 (3) | 70.17 → 69.64 (4) | 69.49 → 71.99 (4) |
| Open | 473.97 → 301.29 (9) | 473.52 → 333.30 (9) | 475.56 → 332.78 (9) | 473.96 → 336.26 (9) | 464.95 → 396.74 (8) |
| Dispatch to reader | 320.60 → 295.94 (8) | 336.32 → 321.04 (7) | 348.79 → 330.05 (5) | 347.89 → 322.37 (5) | 389.79 → 383.77 (5) |
| Wait | 144.77 → 5.34 (9) | 142.90 → 5.75 (9) | 124.88 → 5.12 (9) | 126.25 → 4.30 (9) | 81.67 → 12.41 (9) |
| Adoption | 0.56 → 0.73 (0) | 0.78 → 0.99 (1) | 0.73 → 1.09 (1) | 0.84 → 1.05 (2) | 0.80 → 1.11 (1) |
| Worker launch and Open | 533.73 → 367.21 (9) | 540.53 → 403.49 (9) | 544.77 → 406.71 (9) | 544.42 → 415.45 (9) | 526.29 → 463.82 (8) |
| First UI pass | 689.82 → 655.73 (6) | 686.10 → 687.25 (4) | 688.91 → 684.69 (5) | 695.59 → 680.46 (5) | 681.21 → 710.69 (5) |
| Usable listing | 872.11 → 832.22 (5) | 875.85 → 859.38 (5) | 858.60 → 848.59 (5) | 863.14 → 853.45 (5) | 851.47 → 906.66 (4) |
| First pseudocode | 880.16 → 832.22 (6) | 882.53 → 859.38 (5) | 882.66 → 848.59 (5) | 884.90 → 853.52 (6) | 877.63 → 906.66 (5) |

| Additional metric | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cached navigation (ms) | 1.88 → 2.09 | 2.75 → 1.92 | 1.87 → 6.42 | 2.09 → 2.08 | 2.37 → 2.30 |
| Through cached adoption (ms) | 0.06 → 0.06 | 0.07 → 0.07 | 0.06 → 0.07 | 0.06 → 0.06 | 0.07 → 0.06 |
| Automatic analysis (ms) | 74.28 → 76.13 | 174.04 → 144.90 | 264.45 → 146.40 | 265.15 → 279.70 | 756.84 → 141.68 |
| Text search (ms) | 25.86 → 30.01 | 25.00 → 25.63 | 26.68 → 27.09 | 26.68 → 31.43 | 25.41 → 26.39 |
| Memory search (ms) | 17.56 → 9.04 | 34.32 → 17.43 | 94.57 → 40.98 | 97.72 → 47.63 | 297.04 → 124.57 |
| Memory search (MiB/s) | 0.03 → 0.07 | 59.34 → 116.88 | 84.98 → 196.13 | 82.24 → 168.72 | 107.85 → 257.17 |
| Save (ms) | 74.82 → 79.08 | 114.98 → 124.95 | 111.18 → 117.07 | 125.62 → 121.96 | 227.72 → 228.77 |
| Reopen (ms) | 390.99 → 483.15 | 422.80 → 437.66 | 440.05 → 474.88 | 481.82 → 441.33 | 518.02 → 589.78 |
| Open during reopen (ms) | 244.60 → 244.09 | 262.45 → 265.27 | 268.70 → 271.11 | 290.01 → 249.11 | 257.64 → 308.87 |
| Frame interval p95 (ms) | 14.63 → 16.11 | 14.47 → 15.24 | 14.96 → 15.10 | 15.41 → 14.75 | 16.52 → 14.18 |
| UI callback p95 (ms) | 1.63 → 1.71 | 1.76 → 1.79 | 2.16 → 1.95 | 2.19 → 2.07 | 2.21 → 1.74 |

| Coverage | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Functions | 2 | 1026 | 1026 | 1026 | 1026 |
| Bytes searched | 620 | 2135671 | 8427127 | 8427127 | 33592951 |
| Partial analysis | No | No | No | No | No |

The full timing comparison passed the [regression rules](desktop-performance.md#regression-rules).
Reopen was faster in only 16 pairs. The small input's reopen and its worker
start, and the sparse 8 MiB case's cached navigation and reopen worker
start were flagged as noisy increases. The shortcut for the first launch
does not run during project reopen. The 32 MiB reopen rose from 518.02
to 589.78 ms. There is no general improvement in reopening projects.

Memory search finished sooner in all 45 pairs with the same two wildcard
hits. Automatic analysis was faster in 33 pairs. The largest change was
on the 32 MiB sparse case. The 8 MiB dense case took longer. No discovery
run was marked partial. Each build matched the recorded function inventory,
analysis and main-function digests, selected address, search coverage
and reopened result checks of its counterpart. These generated programs
exercise a small control flow workload with added constant-return functions.

## Worker and desktop memory

Three separate pairs per input used the same builds, renderer, AC power
and input hashes as the latency series. The Windows resource comparison
passed with the same coverage. The loaded sample is the start of the
idle window. Desktop and child readings at each peak come from the same
tree sample. Independent medians need not add up. Sampling may miss
short-lived allocations. Working sets can count shared pages more than
once. Private commit excludes shared pages.

| MiB | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Peak private | 169.4 → 170.3 | 175.7 → 175.5 | 190.7 → 183.0 | 192.1 → 190.2 | 259.8 → 236.5 |
| Desktop at private peak | 119.2 → 120.1 | 121.3 → 120.8 | 122.7 → 122.3 | 121.0 → 120.8 | 120.5 → 121.3 |
| Workers at private peak | 50.1 → 50.3 | 55.1 → 54.7 | 67.4 → 60.7 | 67.6 → 67.6 | 139.3 → 114.5 |
| Peak working set | 179.9 → 181.3 | 186.8 → 186.3 | 199.1 → 192.1 | 201.9 → 200.3 | 257.2 → 241.1 |
| Desktop at working set peak | 112.3 → 113.2 | 113.5 → 114.1 | 113.9 → 114.0 | 112.0 → 114.2 | 113.0 → 112.6 |
| Workers at working set peak | 67.6 → 68.2 | 73.2 → 72.2 | 85.2 → 78.1 | 85.2 → 86.1 | 144.2 → 128.5 |
| Loaded private | 167.9 → 167.9 | 175.7 → 174.8 | 188.2 → 179.2 | 187.3 → 187.7 | 236.6 → 206.0 |
| Desktop loaded | 119.4 → 119.3 | 121.3 → 121.9 | 121.8 → 120.3 | 120.9 → 120.8 | 122.1 → 123.0 |
| Workers loaded | 48.5 → 48.6 | 54.4 → 52.9 | 66.4 → 59.0 | 66.4 → 66.9 | 114.5 → 83.0 |
| After close | 97.2 → 97.4 | 99.2 → 99.7 | 99.6 → 98.4 | 99.2 → 99.7 | 99.8 → 100.5 |

On the sparse 32 MiB PE the loaded worker private commit fell by 31.5 MiB,
while the desktop rose by 0.9 MiB. The tree's private peak fell by 23.3
MiB. At 8 MiB the loaded worker fell by 7.4 MiB for sparse bytes and
rose by 0.5 MiB for dense bytes. The small input’s peak private commit and peak
working set both rose. Idle CPU medians were at most 0.31% of one logical
CPU. A reported zero can reflect timer resolution.

## Worker requests

Here the same current client ran both worker builds against each input.
Each pair requested Open, Graph and Decompile on the same function.
Both client versions verified the complete replies against both workers.
Paths and file identities are part of Open, so each compatibility check
used the same physical file within its comparison. This series excludes
window construction.

| Worker stage (ms) | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Worker launch | 48.14 → 42.37 (4) | 43.05 → 40.02 (7) | 46.95 → 49.54 (4) | 44.21 → 43.39 (5) | 41.98 → 42.77 (2) |
| Registry | 0.00 → 23.95 (0) | 0.00 → 22.37 (0) | 0.00 → 25.82 (0) | 0.00 → 24.16 (0) | 0.00 → 23.77 (0) |
| Engine | 151.61 → 79.40 (9) | 122.26 → 77.74 (9) | 116.24 → 82.80 (9) | 118.70 → 83.71 (9) | 120.06 → 85.71 (9) |
| Registry and engine | 151.61 → 103.79 (9) | 122.26 → 100.49 (9) | 116.24 → 108.62 (6) | 118.70 → 107.20 (9) | 120.06 → 110.66 (8) |
| Read | 0.09 → 0.09 (6) | 0.65 → 0.62 (5) | 2.45 → 2.15 (6) | 2.68 → 2.64 (4) | 8.08 → 8.02 (4) |
| Metadata and hash | 0.12 → 0.13 (4) | 1.49 → 1.51 (2) | 5.55 → 5.27 (7) | 5.56 → 5.61 (3) | 21.96 → 21.93 (4) |
| Snapshot copy | 0.00 → 0.01 (1) | 0.33 → 0.16 (9) | 1.24 → 0.75 (9) | 1.39 → 1.25 (6) | 5.05 → 2.43 (9) |
| Inventory | 0.04 → 0.04 (8) | 0.44 → 0.29 (9) | 0.43 → 0.38 (8) | 0.41 → 0.30 (7) | 0.42 → 0.29 (8) |
| Open encoding | 0.037 → 0.039 (2) | 0.240 → 0.219 (4) | 0.203 → 0.218 (4) | 0.204 → 0.222 (1) | 0.202 → 0.218 (0) |
| Pipe write | 0.041 → 0.029 (8) | 0.269 → 0.237 (9) | 0.282 → 0.265 (5) | 0.276 → 0.237 (8) | 0.265 → 0.247 (6) |
| Reader decoding | 0.079 → 0.069 (7) | 0.249 → 0.254 (4) | 0.244 → 0.236 (4) | 0.242 → 0.245 (6) | 0.250 → 0.264 (5) |
| Open in worker | 152.67 → 106.72 (9) | 128.58 → 108.18 (9) | 129.46 → 122.85 (6) | 132.74 → 122.17 (9) | 160.22 → 149.75 (8) |
| Dispatch to reader | 248.01 → 183.47 (9) | 205.17 → 184.93 (9) | 214.89 → 204.79 (6) | 211.25 → 200.81 (7) | 236.24 → 229.15 (7) |
| Worker launch and Open | 296.14 → 224.22 (9) | 255.07 → 223.65 (9) | 264.07 → 255.83 (7) | 257.45 → 244.46 (6) | 275.83 → 274.17 (7) |
| Graph | 1.03 → 0.83 (7) | 0.82 → 0.92 (4) | 0.84 → 0.88 (3) | 0.88 → 0.82 (5) | 0.89 → 0.83 (6) |
| Decompile | 5.41 → 4.46 (5) | 4.37 → 4.44 (6) | 4.60 → 4.57 (5) | 4.62 → 4.57 (4) | 4.37 → 4.28 (6) |

| Logical bytes | Small | 2 MiB | 8 MiB | 8 MiB dense | 32 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Registry files | 0 → 522289 | 0 → 522289 | 0 → 522289 | 0 → 522289 | 0 → 522289 |
| Scan snapshot | 2560 → 2560 | 2137600 → 56832 | 8429056 → 56832 | 8429056 → 8429056 | 33594880 → 56832 |
| Loader | 2560 → 2560 | 2137600 → 2137600 | 8429056 → 8429056 | 8429056 → 8429056 | 33594880 → 33594880 |
| Builder | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |

The fixed client saw lower median dispatch-to-reader latency on all five
inputs. Encoding and reader decoding were mixed. Encoding measures time
inside the serializer and excludes the old inventory clone. Graph and
Decompile timings also varied in both directions.

Both builds already released the engine builder after initialization.
The worker kept a loader copy in both builds. The scan snapshot shrank
only on the large sparse inputs. These logical byte counts exclude
allocator slack, block indexes and temporary expansion for parsers that
require contiguous bytes. They cannot predict a process peak by themselves.

### Open serialization in isolation

A separate optimized Rust diagnostic compared the owned Open reply and
tagged enum decoder with the borrowed reply and typed Open decoder.
The same in-memory PE metadata used one section, a function every 16
bytes, 17-byte names, and no debug or auxiliary symbol data. After one
warm-up pair, nine pairs alternated order. Each checked byte-identical
JSON and the entire decoded inventory.

| Functions | JSON bytes | Extra inventory bytes | Encode (ms) | Decode (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 1,024 | 46,122 | 50,176 → 0 | 0.151 → 0.054 | 0.681 → 0.207 |
| 262,144 | 12,252,578 | 12,845,056 → 0 | 38.824 → 15.276 | 153.178 → 41.210 |

The extra bytes count the cloned function vector's capacity and name
lengths only. The original inventory and JSON output remain live.
Encoding includes the old clone and its destruction, using the same
reusable output vector for both variants. Decoding excludes transport,
preflight and inventory validation. This standalone probe linked with
an MSVC LNK4098 runtime-library warning. Use the worker measurements
above for actual requests.

## Bounded workloads

Each [workload](desktop-performance.md) ran for nine alternating
pairs after warm-up. Times show median ± median absolute deviation.
Search throughput counts logical bytes in an 8 MiB in-memory domain,
including checks at page boundaries. Repetitive inputs and warm caches
can produce high logical rates. The transfer test measures 128 separate
64 KiB reads from an actual worker, checking every returned byte.

| Work | Reference (ms) | Candidate (ms) | Ref MiB/s | New MiB/s |
| --- | ---: | ---: | ---: | ---: |
| Literal | 27.590 ± 1.163 | 1.344 ± 0.028 | 290.0 | 5951.1 |
| Wildcard | 25.496 ± 1.190 | 0.192 ± 0.007 | 313.8 | 41666.7 |
| Folded ASCII | 26.914 ± 2.556 | 0.178 ± 0.028 | 297.2 | 44969.1 |
| 128 byte pages | 797.194 ± 14.598 | 447.210 ± 29.727 | 10.0 | 17.9 |
| 256-byte near misses | 25.048 ± 0.538 | 17.580 ± 1.420 | 319.4 | 455.1 |
| Common wildcard prefix | 25.729 ± 1.426 | 10.227 ± 0.356 | 310.9 | 782.2 |
| Dense literal | 25.185 ± 0.626 | 0.252 ± 0.016 | 317.6 | 31809.1 |
| Inventory validation | 8.394 ± 0.495 | 5.082 ± 0.318 | – | – |
| Ordered references | 3.128 ± 0.079 | 1.319 ± 0.061 | – | – |
| Permuted targets | 4.041 ± 0.171 | 3.000 ± 0.083 | – | – |
| First filter | 26.994 ± 1.163 | 25.655 ± 1.438 | – | – |
| Hex filter | 15.568 ± 0.532 | 4.362 ± 0.115 | – | – |
| Narrow filter | 14.483 ± 0.440 | 0.020 ± 0.001 | – | – |
| Reserve half the cache | 86.466 ± 0.297 | 0.481 ± 0.015 | – | – |
| Refused reservation | 29.555 ± 0.617 | <0.001 ± <0.001 | – | – |
| Fill cache | 0.370 ± 0.015 | 0.370 ± 0.006 | – | – |
| 128 snapshots | 0.850 ± 0.008 | 0.895 ± 0.036 | – | – |
| 512 admissions under pressure | 3.914 ± 0.004 | 0.206 ± 0.003 | – | – |
| 8,192 lookups | 0.240 ± 0.001 | 0.260 ± 0.007 | – | – |

The inventory test checked 262,144 functions. With 16,384 references,
incoming and outgoing row vectors used 655,360 → 262,144 bytes of
capacity in both ordered and permuted cases. This excludes map nodes.
The first filter includes label preparation. The last filter narrows
the completed results from `1abc` to `1abcd`.

Cache tests used simulated payload charges. One graph stayed pinned in
the 4,096-graph workload. After a successful reservation and release,
a second request for the entire budget exceeded the budget once its
own bookkeeping was included. Rejecting it left **1 → 2,048** graphs
available. The candidate's median refusal time was 0.1 µs, near the
timer resolution. The turnover test admitted 512 graphs into a full
store. Both builds returned 12,288 components over 8,192 subsequent
lookups. The lookup and save-snapshot medians rose slightly. The
19 timed checks and retention checks passed the regression rules.

### Transport allocation check

A separate optimized Rust diagnostic compared the framing code in
`61e8eab` with `009b927`. A 65,536-byte page of decimal 255 values
occupied 262,241 bytes including its envelope and newline. With 8 KiB
reads and four-byte writes the reader and writer each reserved 524,288
bytes before and 262,272 after. That keeps a full page within the
reuse threshold. A 32 MiB payload followed by a newline took 67,108,864
bytes of reader capacity before and 33,554,433 after. Writer capacity
stayed at 33,554,432 bytes. These are vector capacities. The worker
transfer benchmark above includes JSON, pipes and validation.

## Matched headless functions

The separate [matched headless workload](matched-function-performance.md)
used the default locked release of Ghidra Rust and official Ghidra 12.2
PUBLIC with Java 27.0.1.0.3 and a 2 GiB heap limit. Each input hash
matched the corresponding desktop fixture. Both tools opened the same
PE, requested the same eight entries in order, exported listings and
pseudocode and exited. No external libraries, debug information or
automatic discovery were requested. Ghidra used one analysis CPU.

All six timing and resource series agreed on **eight functions and
61 instructions** per process. Instruction addresses and bytes matched
across tools. Each tool's pseudocode was stable across all its runs.
This checks coverage, leaving semantic equivalence untested.

The launch-to-exit column gives median ± median absolute deviation from
five alternating pairs, including the first. Functions per second uses
that same interval. Private commit and working set are median peaks in
three separate pairs with a 10 ms sampling period, summed across each
process tree. The timed runs had no memory sampling.

| Data | Tool | Launch to exit (ms) | Functions/s | Peak private (MiB) | Peak working set (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| 8 MiB | Rust | 413.40 ± 11.46 | 19.35 | 71.8 | 88.2 |
| 8 MiB | Ghidra 12.2 | 17,660.33 ± 185.91 | 0.45 | 532.7 | 491.2 |
| 8 MiB dense | Rust | 380.94 ± 10.73 | 21.00 | 82.0 | 96.8 |
| 8 MiB dense | Ghidra 12.2 | 17,891.47 ± 235.97 | 0.45 | 478.0 | 439.5 |
| 32 MiB | Rust | 451.84 ± 34.64 | 17.71 | 122.5 | 136.9 |
| 32 MiB | Ghidra 12.2 | 17,974.33 ± 504.36 | 0.45 | 528.1 | 525.4 |

This is a startup-heavy task. Six of the eight functions return
constants. Every launch uses fresh settings and a new process, including
JVM startup and Ghidra script loading and compilation. The results
do not establish a desktop, steady-state decompiler or whole-program
analysis speed difference.

## Repeat the measurements

Use the [Windows prerequisites](windows.md), a quiet desktop, a separate
Cargo target and fresh stage directories. Keep renderer, power, display
settings and compiler fixed. See the [desktop runner](desktop-performance.md)
for gates and measurement boundaries, and the [worker
profiler](desktop-profiling.md) for launch and reply checks.

```powershell
$env:CARGO_BUILD_JOBS = '1'
$env:RUST_TEST_THREADS = '1'
$env:CARGO_TARGET_DIR = Join-Path $PWD 'target/perf-build'
python -I -B scripts/benchmark-desktop.py --stage-build target/before --revision 9fceaee --with-hot-paths --overlay-hot-paths
python -I -B scripts/benchmark-desktop.py --stage-build target/after --revision 8c5b91a --with-hot-paths
$client = 'target/after/worker-profile.exe'
$old = 'target/before/worker-profile.exe'
$worker = 'target/after/ghidra-rust.exe'
python -I -B scripts/profile-engine.py $worker $worker --client $client --compat-client $old --pair-clients --scale --repeats 9
python -I -B scripts/profile-engine.py target/before/ghidra-rust.exe $worker --client $client --compat-client $old --scale --repeats 9
python -I -B scripts/benchmark-hot-paths.py target/before target/after --repeats 9
python -I -B scripts/benchmark-desktop.py --pair target/before target/after --scale --repeats 9 --format json
python -I -B scripts/benchmark-desktop.py --pair target/before target/after --scale --repeats 3 --resources --format json
```

For the [matched headless comparison](matched-function-performance.md),
build the default release from `8c5b91a`. Run `benchmark-functions.py`
with `--eight-functions` for each of `--case medium`, `--case dense` and
`--case large`. Use `--repeats 5` for timing and `--repeats 3 --resources`
for memory. Keep the Java installation, Ghidra release, ordered entries
and input digest fixed between each pair of series.
