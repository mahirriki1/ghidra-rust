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

Use `--case expanded` or `--case large` to measure a bigger import with the
same two requested functions. [desktop.c](../tests/fixtures/desktop.c) has
no CRT dependencies. The [generator](../scripts/native-fixtures.py) adds
1,024 unrelated functions and either 2 or 32 MiB of file-backed data.
Linker maps or `nm` supply the exact addresses of `main` and `branch_loop`.
Generated binaries are never run.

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
   missing or overlapping instructions, blank C and unstable output from
   either tool. C output can legitimately differ between tools. Identical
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
