# Matched headless functions in Ghidra 12.2 and Ghidra Rust

Use [benchmark-functions.py](../scripts/benchmark-functions.py) for one
specific task. Start a fresh headless process, import the same local binary,
obtain a listing and C output for the same ordered entries, export the
results, and exit. Run each tool in turn on a quiet machine. The runner
reports costs only after checking every function's instruction starts and
bytes across both tools.

This measures process startup and targeted work together. It cannot answer
how quickly the Swing or Rust desktop becomes usable. See the
[native desktop workload](desktop-performance.md) for Rust UI measurements
and the [differential corpus](analysis-performance.md#differential-comparison-with-ghidra)
for automatic discovery coverage. Whole-program analyzer defaults differ.

See the [Windows eight-function results](windows-open-performance.md#matched-headless-functions)
for matched sparse and dense PE inputs, including timing and process-tree memory.

## Reproduce

Use a trusted official Ghidra 12.2 PUBLIC installation and a supported JDK,
64-bit Python 3, native x86-64 and a locked Rust 1.98.1 release build with
default features. Ghidra and Java run only in this optional developer tool.
Keep Ghidra and its extensions trusted. Windows workers have job and time
limits without filesystem or network isolation, and Ghidra runs with your
permissions on both systems.

On Windows, use x64 MSVC Build Tools with vswhere and a Windows SDK. Supply
paths to Ghidra's installation root and the JDK's Java executable.

```powershell
cargo +1.98.1 build --release --locked --target x86_64-pc-windows-msvc --bin ghidra-rust-headless
$rust = 'target/x86_64-pc-windows-msvc/release/ghidra-rust-headless.exe'
$ghidra = 'C:\tools\ghidra_12.2_PUBLIC'
$java = 'C:\tools\jdk-25\bin\java.exe'
python -I -B scripts/benchmark-functions.py --rust $rust --ghidra $ghidra --java $java --case sample --repeats 3
python -I -B scripts/benchmark-functions.py --rust $rust --ghidra $ghidra --java $java --case sample --repeats 3 --resources
```

On Linux use GCC, GNU nm, bubblewrap, working user namespaces and access
to process accounting in `/proc`. Use an init that reaps descendants in a
container. No display is required.

```sh
cargo +1.98.1 build --release --locked --bin ghidra-rust-headless
python3 -I -B scripts/benchmark-functions.py --rust target/release/ghidra-rust-headless \
  --ghidra /opt/ghidra_12.2_PUBLIC --java /opt/jdk-25/bin/java --case sample --repeats 3
```

Use `--case expanded`, `--case medium`, `--case dense` or `--case large`
to measure a bigger import with the same two requested functions.
[desktop.c](../tests/fixtures/desktop.c) has no CRT dependencies. The
[generator](../scripts/native-fixtures.py) adds 1,024 functions and
2, 8, 8 or 32 MiB of file-backed data respectively. The two 8 MiB cases
exercise a mostly zero-filled region and a deterministic dense region.
Linker maps or `nm` supply the exact addresses of `main` and `branch_loop`.
Generated binaries are never run.

To compare eight functions, add `--eight-functions` to any of these four
cases in both the timed and sampled runs.
The runner resolves `main`, `branch_loop` and the generated functions
`extra_0000`, `extra_0001`, `extra_0255`, `extra_0512`, `extra_0768` and
`extra_1023` from compiler output, in that order. Those six functions
each return a constant. They exercise additional requests in the same
process without modeling six complex decompilations.

For a larger trusted local input, replace `--case sample` with
`--input PATH --kind pe --addresses 140001000,140001040` or the equivalent
for `--kind elf`. Supply 1–8 distinct executable function starts in hex in
the original image's address space. The example addresses are illustrative.
The runner stages a private copy of at most 128 MiB. Choose small enough
targets to fit the workload's 2,048 instructions and 2 MiB of C per entry.
Unsupported, partial or differently decoded functions may fail the check.
Preserve failures with the corresponding report.

## What each launch does

1. The host computes the staged input's SHA-256 and alternates launch order
   between rounds. All launches count, including the first. There is no
   simultaneous analysis or reuse of a worker, Java process or project.
2. Rust opens the binary through the [headless API](headless.md) with
   `--no-debug-info`, requests `info`, then one `function` per entry.
   Each graph and decompilation must be computed, uncached and present.
   A graph warning invalidates the result. The ordinary disposable worker,
   resource limits and Linux isolation remain in effect.
3. Java runs the installed `ghidra.Ghidra` launcher with
   `ghidra.app.util.headless.AnalyzeHeadless`, the distribution's common
   and platform VM arguments, a 2 GiB heap cap, two parallel GC threads and
   two compiler threads. It uses fresh settings, cache, temporary and project
   directories. The runner passes `-max-cpu 1`, `-noanalysis`,
   `-readOnly`, `-deleteProject`, an explicit PE or ELF loader and
   `-loader-loadLibraries false`. This invokes the official entry point
   directly without saving a JDK preference through the launch scripts.
4. The [post-script](../scripts/ghidra/MatchedFunctions.java) checks the
   imported digest, translates ELF image-base changes, follows flow from
   the requested executable entries with code analysis disabled, creates
   missing functions and enumerates each function body. For entries already
   created by the loader, it recomputes the body from flow without following
   calls into other functions. PE exports can otherwise retain a single
   placeholder byte with automatic analysis disabled. It uses one
   `DecompInterface` with a 30-second limit per function and disposes it
   at the end. The outer process timeout is 360 seconds.
5. The runner requires a matching input hash, architecture, ordered entries
   and sorted pairs of instruction address and exact bytes. It rejects
   duplicate JSON fields, ambiguous replies, missing instructions,
   overlapping or overflowing instruction spans, blank C and unstable
   output from either tool. C output can differ between tools. Identical
   instruction coverage does not establish identical control flow or
   equivalent decompilation semantics.

The Ghidra 12.2 source references are `HeadlessAnalyzer.analyzeProgram`,
`AnalyzeHeadless`, `DisassembleCommand`, `FlatProgramAPI.createFunction`,
`CreateFunctionCmd.getFunctionBody`
and `ElfLoader.getElfOriginalImageBase` in `Base-src.zip`, plus
`DecompInterface` in `Decompiler-src.zip`. With automatic analysis disabled
the headless path still calls the post-script. No Ghidra files are copied
into the Rust application or modified in the installation.

## Read the evidence

The runner prints the path of a fresh
`target/ghidra-differential/matched-*.json`. Check the hashes, import
settings, JDK and compiler, actual heap, order, per-launch system CPU
load, worker counts, individual values, medians, median absolute deviations
and ranges. A failed run records the reason and omits the comparison.
The workflow keeps hashes and sizes for the exported code. Treat local
reports as private.

The summary gives the verified function and instruction counts and the
functions per second for the entire launch, including import and exit.
This rate depends on the number and complexity of the requested functions.
It does not estimate steady-state decompilation throughput.

Wall time begins before process creation and ends after exit. It includes
Rust IPC and JSON serialization, JVM initialization, Ghidra script loading
and compilation, and each tool's export. Fresh Java directories in every
round differ from a returning user's warm installation. Filesystem caches,
background load, analyzer internals, export formats and resource limits are
not interchangeable. A JVM heap cap does not limit its entire process tree.

Run `--resources` separately. The observer waits 10 ms between active
samples and reports contemporaneous process-tree totals, sample counts,
collection cost and process counts. Windows reports working set and private
commit. Linux reports RSS and PSS. The tree includes the headless host,
worker or JVM, native decompiler and any observed launcher descendants.
The observer itself is excluded. Short-lived processes and peaks can be
missed. Compare memory only on the same OS with the same sampling mode.

## Windows measurements on 29 December 2026

On the same Windows 11 x64 host (10.0.26300, Ryzen 9 8945HS, 16 logical
CPUs, 15.3 GiB usable RAM, Balanced power plan), the two tools agreed
on the instruction address and byte pairs for all 18 instructions in
`main` at `0x140001070` and 31 in `branch_loop` at `0x140001000`.
Each produced stable, nonempty C within a case, including across timing
and sampling runs. The C differed between tools. Neither process used a
desktop renderer.

The [runner](../scripts/benchmark-functions.py) at `4a5ad55` ran the
commands above for `sample` and `large` under one exclusive host build
lock, alternating order for three fresh launches per tool and case, then
three separate launches per tool and case with memory sampling. Background
desktop work was possible. No concurrent builds were observed. The five
one-second CPU readings before each group had medians below 9%. CPU below
is whole-host busy time including the workload, from the timing runs.

| Input | Headless tool | Wall ms, median (MAD) | Range ms | Host CPU range |
| --- | --- | ---: | ---: | ---: |
| Sample | Rust | 283 (1.4) | 282–318 | 7.6–10.9% |
| Sample | Ghidra 12.2 | 12,323 (162) | 12,161–14,327 | 12.8–13.7% |
| Large | Rust | 321 (6.4) | 301–327 | 7.6–12.7% |
| Large | Ghidra 12.2 | 13,479 (45) | 13,434–13,689 | 14.2–15.3% |

| Input | Headless tool | Peak working set MiB, median [range] | Peak private commit MiB, median [range] | Samples per launch |
| --- | --- | ---: | ---: | ---: |
| Sample | Rust | 74 [71–75] | 58 [52–58] | 8–12 |
| Sample | Ghidra 12.2 | 479 [450–511] | 519 [497–540] | 410–452 |
| Large | Rust | 160 [157–168] | 149 [144–156] | 11–12 |
| Large | Ghidra 12.2 | 493 [488–505] | 516 [494–544] | 450–462 |

Each sampled tree reached three processes. Rust's peaks included three
processes. The Java tree's working-set peak included three, and its private
commit peak included one or three. The sampler counted all descendants
of the host, including the worker or native decompiler, without retaining
process names. Collection took 14.4–16.1 ms per sample on average per
launch, in addition to the 10 ms wait. Host CPU during the sampled runs
ranged from 10.1% to 24.0%. The short Rust runs leave more room for missed
peaks. The Java measurements include fresh settings and script compilation
on every run. Their costs were not timed separately. No full-analysis,
steady-state or UI comparison follows from these figures.

### Reproduction details

- Rust 1.98.1 x64 MSVC, default release at `d55dc21`. Headless executable
  SHA-256 `cc097085ba65170f2030dd5b4a5d880ac25a54c33e0927971e26ac1d9ad102a1`.
- Official 12.2 PUBLIC build 20261016, revision
  `8ca9077040cc43cd790babcfccf19475622a3e9a`, Java 27.0.1.0.3,
  2,147,483,648-byte maximum heap, `x86:LE:64:default`, Windows compiler
  specification, no rebase.
- MSVC 14.51.36231. Sample PE, 2,560 bytes, SHA-256
  `49a65ee9108554a44ab397fd92c0adff001673377abec7458afbe756ac0e4179`.
  Large PE, 33,594,880 bytes, SHA-256
  `fdfc98c60c8d3b149c205202e96c3b8c121207c15d62ddbb7d208acd18a24485`.
- An earlier smoke run exposed one-instruction Ghidra exports for the
  imported entry placeholders. The runner rejected the comparison.
  Only runs after recomputing the bodies and verifying exact coverage
  contribute to these tables.
