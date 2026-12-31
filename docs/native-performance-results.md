# Native Windows desktop measurements

On 30 December 2026, the [paired desktop workload](desktop-performance.md#alternate-two-local-builds)
reached a usable listing, a visible cached function and the end of automatic
analysis sooner in all 27 timed pairs. **The timing check failed.** On all
three inputs, more time elapsed from dispatch of the initial Open request
to its adoption in the UI. The median time to the first UI pass also increased.
The memory check passed, with a power change during that series.

## Method

The reference was `e3bb8c23e01f12368f0406e9895318f6a6972d5a` with the measurement
hooks and the original desktop behavior. The candidate was
`d827e1cf37a07783099613f95533f20cfda641bd`. The runner staged each
release from a clean Git archive with Rust 1.98.1 x64 MSVC,
`capture,performance`, the same engine pin and identical scenario code.
The reference executable SHA-256 was
`96295a9a8d9d7e942b1e2f2d1bf855facd98994d7d06b0162005bcb35a168f38` and the
candidate was `3cc9e7abc5872506c32d5b5665aecc39a7547c8151578ec457e49fe01be2304c`.

The host was Windows 11 Pro 10.0.26300, Ryzen 9 8945HS, 16 logical CPUs,
15.3 GiB usable RAM and MSVC x64 14.51.36231. It used Radeon 780M
driver 32.0.21018.14, OpenGL 3.3 Core Profile 25.10.250611, a 2880 × 1800
display at 120 Hz and a 1296 × 761.5 point viewport at 2×. Default swap
settings were unchanged. No other build or benchmark ran under the host
lock during the series. The machine was shared and had background load.

Every launch used a locally built [original PE fixture](../tests/fixtures/desktop.c).
The larger cases add 1,024 functions and 2 or 32 MiB of file-backed data.
The fixtures were never executed. In all 72 measured launches the runner
verified the requested instructions, graph, C output, semantic mappings,
discovery, strings, searches, references and restored project. The checked
hashes and counts agreed across builds and modes. Neither build reported
partial discovery on these inputs.

| Fixture | File bytes | Functions | SHA-256 |
| --- | ---: | ---: | --- |
| sample | 2,560 | 2 | `49a65ee9108554a44ab397fd92c0adff001673377abec7458afbe756ac0e4179` |
| expanded | 2,137,600 | 1,026 | `0a3f44a0c73ce07d8eadf2e09c5d57d70e200553ea299c5ebeee438c4f95f3e7` |
| large | 33,594,880 | 1,026 | `fdfc98c60c8d3b149c205202e96c3b8c121207c15d62ddbb7d208acd18a24485` |

Each series warmed each build once on the small input. Fresh processes
then ran sequentially, reversing the starting build between rounds and
adjacent fixtures. Filesystem caches stayed warm. The timing series used
nine pairs per input. Three more pairs per input sampled resources.
Tables show reference → candidate medians ± median absolute deviation
(MAD), unless marked. No outliers were removed.

## Desktop results

AC power and the Balanced plan were observed before and after timing.
The five one-second preflight CPU readings had a median of 10.4%.
There were 2,387,028 KiB free before timing. These milliseconds include
native launch and UI scheduling where applicable. The listing requires a
fully visible selected instruction in the Program listing after dismissing
the first-open prompt. UI times end before display presentation.

| Metric | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Launch to first UI pass | 417.6 ± 3.2 → 467.7 ± 10.3 | 415.7 ± 8.0 → 457.1 ± 4.2 | 453.8 ± 10.9 → 480.3 ± 9.2 |
| Usable listing | 668.0 ± 13.8 → 578.2 ± 11.2 | 690.3 ± 19.9 → 562.6 ± 4.9 | 769.7 ± 21.5 → 588.1 ± 15.1 |
| First pseudocode | 674.5 ± 12.3 → 578.2 ± 12.9 | 698.5 ± 17.8 → 567.5 ± 8.8 | 778.5 ± 23.7 → 591.4 ± 22.7 |
| Cached navigation | 7.80 ± 0.40 → 1.12 ± 0.08 | 7.43 ± 0.51 → 1.19 ± 0.09 | 7.43 ± 0.73 → 1.12 ± 0.07 |
| Cache lookup and adoption | 0.003 ± 0.001 → 0.011 ± 0.001 | 0.003 ± 0.001 → 0.015 ± 0.004 | 0.003 ± 0.001 → 0.012 ± 0.001 |
| Through cache adoption | 0.038 ± 0.003 → 0.041 ± 0.006 | 0.040 ± 0.008 → 0.046 ± 0.009 | 0.050 ± 0.007 → 0.043 ± 0.003 |
| Initial worker setup | 49.08 ± 2.32 → 46.40 ± 3.58 | 50.23 ± 1.30 → 44.28 ± 3.05 | 47.89 ± 2.13 → 44.20 ± 1.55 |
| Initial process creation | 45.54 ± 2.31 → 43.48 ± 2.54 | 46.54 ± 1.25 → 40.78 ± 3.06 | 45.07 ± 1.80 → 40.89 ± 1.48 |
| Open dispatch to adoption | 196.3 ± 9.0 → 315.0 ± 10.9 | 204.8 ± 7.2 → 309.1 ± 8.3 | 247.0 ± 6.7 → 317.3 ± 6.3 |
| Worker’s own Open | 100.0 ± 3.0 → 129.6 ± 2.3 | 108.4 ± 3.1 → 136.0 ± 4.5 | 159.1 ± 3.1 → 172.4 ± 5.8 |
| Engine initialization in Open | 99.0 ± 3.1 → 128.7 ± 2.4 | 101.2 ± 2.8 → 129.6 ± 5.5 | 104.0 ± 1.6 → 129.9 ± 4.1 |
| Auto analysis | 89.5 ± 0.3 → 58.0 ± 2.1 | 1371.5 ± 0.2 → 140.7 ± 0.4 | 1605.1 ± 0.6 → 382.3 ± 1.5 |
| Text search | 25.1 ± 0.4 → 24.5 ± 0.3 | 24.8 ± 0.5 → 25.0 ± 0.2 | 25.0 ± 0.3 → 25.0 ± 0.4 |
| Memory search | 16.3 ± 0.3 → 16.5 ± 0.2 | 33.1 ± 0.3 → 33.4 ± 0.2 | 282.9 ± 0.3 → 283.2 ± 0.1 |
| Embedded save | 49.4 ± 0.8 → 49.6 ± 0.9 | 58.0 ± 0.4 → 66.2 ± 2.2 | 257.7 ± 16.7 → 140.9 ± 0.5 |
| Project reopen | 267.1 ± 16.2 → 259.4 ± 8.5 | 286.2 ± 10.2 → 276.6 ± 1.5 | 516.9 ± 15.3 → 382.0 ± 7.0 |
| Before reopened Open | 78.2 ± 6.5 → 71.0 ± 2.1 | 95.3 ± 2.2 → 88.9 ± 3.0 | 278.1 ± 11.3 → 157.8 ± 3.6 |
| Reopened Open | 172.2 ± 6.1 → 173.3 ± 5.0 | 178.7 ± 6.2 → 175.8 ± 2.0 | 228.5 ± 9.5 → 211.7 ± 4.0 |
| Frame interval p95 | 9.31 ± 0.27 → 9.57 ± 0.35 | 9.48 ± 0.45 → 9.88 ± 0.46 | 9.39 ± 0.12 → 9.88 ± 0.27 |
| UI callback p95 | 0.98 ± 0.04 → 1.04 ± 0.02 | 1.21 ± 0.07 → 1.25 ± 0.05 | 1.22 ± 0.05 → 1.30 ± 0.06 |

The candidate starts opening the binary while eframe creates the window.
Both the worker's own Open and the UI's dispatch-to-adoption interval
increased. The latter includes waiting for the window. The two phases
overlap, so adding their medians would double count work. Neither build
met the 250 ms listing goal. Cache lookup itself took microseconds and
its median increased. The candidate can draw a complete hit in a second layout
pass in the same frame. This does not measure when the monitor showed it.

On the 32 MiB input all nine paired saves and reopens finished earlier.
Most of the reopen difference occurred before dispatch to the new worker.
The embedded project grew from 33,783,808 to 33,882,112 bytes. On the
2 MiB input the median save took longer. The 32 MiB memory search
exceeded the 100 ms target in both builds.

### Frames during automatic analysis

The two p95 rows above use the median of nine per-run p95s, each over 60
intervals of alternating mapped selections. The following p95 values pool
only intervals that began during analysis. Parentheses count intervals or
callbacks over 16.67 ms out of all included. Less work overlapped the
fixed frame sequence in the candidate because analysis ended sooner.

| Metric | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Interval p95 (over budget / all) | 9.50 (0/99) → 10.91 (0/63) | 9.48 (0/540) → 10.29 (1/153) | 9.48 (0/540) → 10.33 (0/414) |
| UI callback p95 (over budget / all) | 1.21 (0/99) → 1.22 (0/63) | 1.25 (0/540) → 1.54 (0/153) | 1.25 (0/540) → 1.38 (0/414) |

Frame p95 did not improve. Faster completion of background work can
reduce how many frames it spans without reducing the cost of an individual
frame. System load and renderer scheduling varied between runs.

## Process tree and retained bytes

The resource run began on AC and ended on battery. The preflight CPU
median was 10.9% with 2,324,304 KiB free. Treat these memory readings as
observations under mixed power. The sampler waited 50 ms between active
snapshots. Both memory peaks and both idle readings included the desktop and
one worker in every run. The worker changed on reopen. Only the desktop
remained at the post-close reading. Each active CPU window had a stable
two-process tree. CPU percentages use one logical CPU as 100%.

| Metric | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Peak working set (MiB) | 179.9 ± 0.0 → 179.8 ± 0.4 | 194.5 ± 0.1 → 187.1 ± 0.2 | 412.6 ± 0.3 → 255.5 ± 6.6 |
| Peak private commit (MiB) | 173.3 ± 3.2 → 171.7 ± 3.0 | 185.1 ± 0.3 → 183.4 ± 0.4 | 400.3 ± 0.1 → 250.3 ± 11.2 |
| Loaded private commit (MiB) | 167.0 ± 2.1 → 170.0 ± 0.1 | 180.6 ± 0.1 → 177.9 ± 0.5 | 279.8 ± 0.8 → 236.0 ± 1.0 |
| Closed private commit (MiB) | 96.9 ± 0.5 → 97.9 ± 0.0 | 99.7 ± 0.1 → 98.9 ± 0.8 | 100.6 ± 0.7 → 98.9 ± 0.3 |
| Samples per launch | 49 ± 0 → 48 ± 1 | 62 ± 1 → 49 ± 0 | 74 ± 1 → 54 ± 0 |
| Stable active window (ms) | 391.0 ± 2.8 → 393.2 ± 0.7 | 388.4 ± 0.6 → 389.0 ± 4.7 | 465.1 ± 7.8 → 388.1 ± 0.5 |
| Idle tree CPU (%) | 0.00 ± 0.00 → 0.00 ± 0.00 | 0.00 ± 0.00 → 0.00 ± 0.00 | 0.00 ± 0.00 → 0.00 ± 0.00 |
| Active tree CPU (%) | 51.96 ± 12.33 → 39.81 ± 3.14 | 36.20 ± 8.13 → 48.19 ± 3.92 | 100.78 ± 15.40 → 112.73 ± 7.92 |
| Observation cost (ms) | 15.30 ± 0.11 → 15.37 ± 0.00 | 15.65 ± 0.12 → 15.91 ± 0.65 | 15.72 ± 0.04 → 15.58 ± 0.17 |

Working set counts shared pages in each process. Private commit can
include nonresident memory. Sequential snapshots can miss brief peaks.
The observer, compositor and GPU allocations outside the tree are excluded.
A zero idle reading indicates no measured tick increase over five seconds.

Both the initial and replacement workers reported three full image
payloads in the reference and two after initialization in the candidate.
For the largest image, the bytes beyond a single copy went from 67,189,760
to 33,594,880 per worker. The loader and immutable scan snapshot remain.
Three copies can coexist during initialization. The [payload counters](desktop-profiling.md#immutable-image-payloads)
exclude allocator slack and indexes. Project saves also switched to streamed
BLOB writes. The tree measurements cannot isolate each change's contribution.

## Separate diagnostics

An [application-only profile](desktop-profiling.md#record-a-profile)
used the same candidate and renderer in a separate AC session with
three launches per fixture. It saw a different frame cadence. On the large
input, all 61 intervals starting during analysis exceeded 16.67 ms and
their p95 was 48.68 ms. The trace cannot separate swap, rendering or
event-loop delays outside the UI. Keep this series separate from the
paired timing results.

| Candidate profile | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Open adopted before drawing | 3/3 | 3/3 | 3/3 |
| Graph handed off during launch | 3/3 | 3/3 | 3/3 |
| Cache redraw in same frame | 3/3 | 3/3 | 3/3 |
| Open waiting after validation (ms) | 75.93 ± 1.15 | 77.29 ± 10.48 | 20.50 ± 5.17 |
| Graph waiting after validation (ms) | 6.93 ± 0.06 | 7.56 ± 0.01 | 7.80 ± 0.02 |
| Graph handoff to usable listing (ms) | 116.54 ± 5.34 | 123.52 ± 0.29 | 123.21 ± 3.22 |
| Discovery requests per launch | 2 | 10 | 10 |
| Progress messages per launch | 5 ± 0 | 61 ± 0 | 61 ± 0 |
| Early discovery dispatches per launch | 1 ± 0 | 9 ± 0 | 9 ± 0 |
| Active analysis time outside UI | 97.2% | 97.0% | 97.4% |

The counts of requests were identical across the three launches for
each input. The time share pools all intervals that began during analysis. A complete discovery batch still reports phase
boundaries and final counts. Fewer intermediate messages can fit alongside
the terminal reply in the desktop's bounded eight-event poll.

The [display-free worker check](desktop-profiling.md#production-client-on-windows-and-linux)
used the same reference and an earlier candidate, `53e93c9`, before the
final UI and progress changes. One fixed client ran nine alternating pairs
per input on AC after a warm-up. The Open, Graph and Decompile reply
digests matched. Times below are medians (minimum–maximum) in milliseconds.
The 3.7 s process launch on the reference is included. These data do not
establish a general improvement in worker creation time.

| Metric (ms) | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Worker setup | 33.83 (32.80–36.31) → 36.13 (33.44–42.29) | 33.11 (32.62–40.11) → 34.80 (16.02–40.71) | 36.67 (33.89–3709.12) → 35.67 (33.08–41.24) |
| Process creation inside setup | 31.63 (30.65–33.69) → 33.96 (31.30–39.57) | 31.00 (30.48–36.40) → 32.60 (13.75–38.45) | 34.37 (31.66–3705.34) → 33.29 (30.80–38.84) |
| Open until reader | 183.45 (180.68–188.23) → 183.86 (177.33–199.63) | 189.25 (184.45–196.50) → 189.63 (183.63–194.21) | 240.01 (237.79–290.71) → 228.67 (224.46–268.71) |
| Worker Open | 113.48 (110.65–117.62) → 111.65 (108.27–116.85) | 118.56 (115.76–124.49) → 117.97 (114.64–123.49) | 169.78 (167.93–212.71) → 157.25 (154.87–183.18) |
| Engine initialization inside Open | 112.53 (109.41–116.64) → 110.72 (107.33–115.88) | 111.41 (108.26–117.27) → 111.96 (108.70–117.37) | 114.70 (112.25–155.72) → 117.30 (115.72–142.36) |
| Snapshot copy inside Open | 0.01 (0.01–0.06) → 0.01 (0.01–0.01) | 0.32 (0.27–0.39) → 0.34 (0.32–0.39) | 4.62 (4.16–6.06) → 4.54 (4.13–4.84) |
| Graph until reader | 0.69 (0.66–0.94) → 0.72 (0.68–0.80) | 0.69 (0.64–0.73) → 0.70 (0.66–0.84) | 0.70 (0.66–0.89) → 0.70 (0.67–0.87) |
| Decompile until reader | 3.99 (3.69–4.62) → 4.10 (4.05–5.42) | 3.93 (3.71–4.42) → 4.05 (3.98–5.52) | 4.10 (3.58–5.53) → 3.98 (3.91–5.54) |

### Load during each launch

Whole-host CPU busy percentages include the workload and background
tasks. Cells show medians (minimum–maximum). The worker row refers to
the earlier worker pair and the profile row to the candidate only.

| CPU busy (%) | Small | 2 MiB | 32 MiB |
| --- | ---: | ---: | ---: |
| Desktop time | 31.3 (26.4–40.5) → 32.4 (28.1–40.2) | 29.3 (23.2–43.0) → 32.5 (28.0–44.9) | 25.2 (22.1–36.4) → 29.1 (25.5–42.4) |
| Tree sampling | 13.3 (11.4–23.4) → 13.0 (12.6–19.4) | 14.7 (13.9–18.4) → 14.7 (13.6–22.1) | 14.2 (14.1–22.3) → 13.8 (12.8–18.8) |
| Worker without display | 8.0 (6.9–9.6) → 8.6 (7.6–17.6) | 8.0 (6.9–11.8) → 7.5 (6.3–9.7) | 7.8 (6.3–13.7) → 8.4 (7.3–13.4) |
| Candidate profile | 5.9 (4.5–6.5) | 6.0 (5.5–7.9) | 5.4 (4.9–7.8) |

The [Ghidra 12.2 results](matched-function-performance.md#windows-measurements-on-29-december-2026)
are separate headless measurements of two functions with matched
instruction addresses and bytes. They do not measure either desktop or
establish equivalent whole-program analysis. No eight-function timings
or matched Linux desktop measurements were collected for this revision.
