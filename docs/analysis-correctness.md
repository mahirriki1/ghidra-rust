# Static analysis correctness

Use the [worker regression tests](../tests/correctness/mod.rs) to check
individual analysis decisions. Use the [Ghidra comparison](analysis-performance.md#differential-comparison-with-ghidra)
to score both tools on the same larger set of inputs. Both suites build
original sources in temporary or ignored directories. Neither runs the
compiled fixtures.

## Run the worker corpus

Run these commands from the repository root on x86-64 Linux with the pinned
Rust toolchain, GCC, G++, GNU binutils and working bubblewrap isolation.
The x86 tests require GCC and the linker to support `-m32`. They use no
32-bit startup objects or libraries.

```sh
cargo test --locked --test linux_worker correctness::
```

For the full matrix, also put Clang and LLD with x86 and AArch64 targets
on `PATH`. The optional test fails if those tools cannot build a target.
The AArch64 checks use the worker's own decoder and decompiler on the host.

```sh
cargo test --locked --test linux_worker correctness:: -- --include-ignored --nocapture
```

| Sources | Compiler and ELF targets | Optimization | Link and symbol variants | Images |
| --- | --- | --- | --- | ---: |
| [Flow](../tests/fixtures/correctness/flow.c) and [joins](../tests/fixtures/correctness/joins.S) | GCC x86, x86-64 | O0, O2 | Static, with symbols and stripped | 8 |
| Flow and joins | Clang x86, x86-64, AArch64 | O0, O2 | Static, with symbols and stripped | 12 |
| [Exceptions and wrappers](../tests/fixtures/correctness/exception.cpp) | G++ x86-64 | O0, O2 | PIE and non-PIE, with and without PLT calls, with symbols and stripped | 16 |
| [Nested switches](../tests/fixtures/correctness/nested.c) | GCC x86-64 | O2 | PIE and non-PIE, with symbols and stripped | 4 |

The default set covers 28 binaries. The Clang test brings the count to 40.
The [exception tests](../tests/correctness/exceptions.rs) also check 15 negative
cases. Eight stripped C++ inputs have an unsupported exception table encoding.
The worker must keep the warning and omit the handler evidence. Seven more
cases cover writable slots, duplicate or overlapping writes, a nonzero addend,
a weak symbol, a truncated relocation and an inconsistent RELRO file offset.
These must preserve fallthrough at both the indirect call and its caller.

## What the checks establish

- **Inventory and calls.** The test harness reads the original ELF symbols.
  The worker receives only the selected image. For freestanding programs,
  both links must have identical entry points and identical addresses and
  bytes in `.text` and `.data`. Discovery must find exactly four functions,
  and the graph and reference index must agree on all three direct calls.
- **Register values.** Assembly fixes two branch shapes across compilers.
  The load after an agreeing join must reference the first word at the
  expected instruction. A conflicting join must yield no concrete read.
  The C update must read and write the expected four-byte slots.
- **Exceptional flow.** One or two short wrappers around an imported exit end the
  caller's block. A third level receives no inference. A conditional wrapper
  retains fallthrough. A protected
  call that may return has both normal and exception edges. A throw has only
  the exceptional edge. A helper called only by the handler must appear in
  discovery and in the graph at the same call site.
- **Indirect imports.** The tests identify the imported function's slot
  from the original dynamic relocations. A verified indirect exit must name
  that slot in the no-return evidence. The slot must remain data. Request
  pseudocode before the graph and check the mappings again after navigation.
  Fresh workers also go directly to the stripped exception function and
  the wrapper's caller before discovery. An existing analyst name must
  survive the first render.
- **Switches.** A stripped tail destination needs independent unwind and
  branch evidence. The graph must recover both computed jumps and expose the
  helper called only from an inner case. Discovery must agree on its call site.
- **Decompiler consistency.** For each selected function, require pseudocode
  and at least one mapped instruction. Every mapped address must be an
  instruction start in that function's graph. Optimized-away instructions
  can lack a mapping. This check cannot establish equivalent program behavior.

The [graph tests](../src/analysis/cfg/propagation_tests.rs) also cover
retracting provisional loop values, register aliases, calls, loads, scaled
indexes and bounded fallback. [Name tests](../tests/demangle_backend.rs)
check compiler-generated Rust and C++ symbols with ELF version suffixes.

## Indirect calls and references

The separate [headless test](../tests/headless/indirect.rs) analyzes an
[x86-64 caller](../tests/fixtures/correctness/indirect.S) linked with
[two C callees](../tests/fixtures/correctness/indirect.c). The assembly
keeps the six indirect sites fixed while the C callees vary by optimization
level. The test reads relative operands from the image independently of
worker output. Three sites should have hints, including two through the
same read-only slot. Conflicting destinations, different source slots and
a writable pointer should produce none. Only the two direct calls should
appear as callers. The final indirect call must still read its slot.

On x86-64 Linux, run
`cargo test --locked --test headless cross_block_indirect_calls_and_references`
with GCC and GNU strip for four static ELF variants. The Windows build
script supplies eight PE and ELF variants via `GHIDRA_RUST_TEST_INDIRECT`,
a platform-separated list of fixture paths. Both sets include unoptimized
and optimized callees, with symbols and stripped. Each case checks live
and saved references, refresh, function removal and undo. These checks
are separate from the 40-image comparison below.

[Optimized C callers](../tests/fixtures/correctness/optimized_calls.c)
also exercise GCC's choice of instructions and registers at `-O2`. Only
the fixed caller should have a candidate. The mutable one must remain
unresolved. The same source includes a signed minimum. The
[instruction evidence test](../tests/headless/insights.rs) checks
[original x86-64 routines](../tests/fixtures/correctness/insights.S)
before and after project replay, including a protected call with two-byte
exception offsets, ambiguous layouts, changed flags, near matches for
library routines and user-defined argument storage.

Run `cargo test --locked --test headless` on x86-64 Linux with GCC. On
Windows, `scripts/build-windows.ps1` supplies `GHIDRA_RUST_TEST_INSIGHTS`.
The additional GCC caller test accepts a linked ELF path through
`GHIDRA_RUST_TEST_OPTIMIZED_CALLS` on Windows. Build it with
`gcc -O2 -static -nostdlib -fno-pie -Wl,-e,fixed_caller tests/fixtures/correctness/optimized_calls.c -o target/optimized.elf`.

## Compare the same 40 images with Ghidra

This comparison is optional. On Linux, install Ghidra, a compatible JDK and
GNU `timeout`. Put the JDK on `PATH` and set `JAVA_HOME`. Run the tests
serially so the headless projects use one JVM at a time.

```sh
GHIDRA_RUST_CORRECTNESS_GHIDRA_HOME="$HOME/tools/ghidra_12.2_PUBLIC" \
  cargo test --locked --test linux_worker correctness:: -- \
  --include-ignored --nocapture --test-threads=1
```

The [test harness](../tests/correctness/comparison.rs) checks each worker
result against addresses from the original symbols. It gives Ghidra a copy
of each positive input without the answers. It never passes the damaged
variants to Ghidra, which runs outside the worker sandbox. Each group uses a
fresh temporary project with the default analyzers, one analysis CPU, a
2 GiB heap, library loading disabled and a 60-second limit per image.

The [postscript](../tests/correctness/ghidra/CollectFacts.java) undoes ELF
rebasing and exports functions, direct calls and concrete memory accesses.
The test fails on a missing export, analysis timeout or input hash mismatch.
It prints one `CORRECTNESS` JSON record per case. Ghidra differences are
reported for inspection. Only the source expectations gate the worker.

| Metric | What counts as one match |
| --- | --- |
| `entries` | Exact entry address of an authored function |
| `calls` | Caller entry and direct callee entry, counted once per pair |
| `accesses` | Function entry, concrete data target and read/write direction, counted once per tuple |

The memory comparison covers only the flow fixtures. The checks for
instruction PCs, access widths, conflicting joins, switch edges, no-return
evidence, landing pads and decompiler mappings are worker assertions.
The score measures recovery of selected facts. It does not penalize extra
functions or establish semantic equivalence.

### Source-level results

On 2026-12-27, the Linux comparison used GCC and G++ 14.2, Clang 20.1.2,
Ghidra 12.2 and JDK 25. The preceding Rust worker came from commit
`302a6e4`. For that measurement the same harness recorded missing facts
without requiring the new graph features. All 40 input hashes matched
across the three tools.

| Selected source facts, summed over all images | Previous Rust worker | Updated Rust worker | Ghidra |
| --- | ---: | ---: | ---: |
| Function entries | 198/204 | 204/204 | 198/204 |
| Direct caller and callee pairs | 144/160 | 160/160 | 144/160 |
| Memory accesses by function, target and direction | 40/60 | 60/60 | 60/60 |

The updated worker found 20 reads after agreeing joins, 12 previously
missing calls from exception handlers and four calls inside inner switch
cases. It also found the handler helper in two more stripped images and
the nested switch and its helper in two stripped images.

The previous worker and Ghidra missed different entries. Ghidra missed
`main` in six optimized stripped images. It decoded the same instruction
and direct destination as the updated Rust worker for all 16 missing
pairs. Twelve calls from handlers and four from `main` lacked the expected
function ownership. The JSON field `ghidra_site_without_expected_owner`
lists the expected caller, instruction and destination for these cases.
These addresses diagnose differences after scoring. They never seed analysis.

## Reading the larger Ghidra comparison

The [differential corpus](../tests/fixtures/README.md#differential-corpus)
uses a different program and a separate oracle. Run the
[documented benchmark](analysis-performance.md#differential-comparison-with-ghidra)
and retain its input hashes, tool versions, per-case results and failures.
Compare exact entries, direct call sites and decompilation outcomes before
interpreting timing. A single repetition is useful for a correctness check.

For example, on 2026-12-27 one Linux run used GCC 14.2, Ghidra 12.2 and
JDK 25. PIE and non-PIE had identical results in each row below. Each count
is **per binary**. An entry match uses the primary corpus scope.

| Input | Ghidra Rust entries | Ghidra entries | Ghidra Rust decompiled | Ghidra decompiled |
| --- | ---: | ---: | ---: | ---: |
| O0 with symbols | 321/321 | 321/321 | 32/32 | 32/32 |
| O0 stripped | 321/321 | 23/321 | 32/32 | 22/32 |
| O2 with symbols | 323/323 | 321/323 | 32/32 | 32/32 |
| O2 stripped | 321/323 | 21/323 | 32/32 | 21/32 |

Both tools matched all 224 scored direct calls. The Rust worker decompiled
256 of 256 requested targets and Ghidra decompiled 214. Ghidra's missing
decompilations were undiscovered targets. The Rust worker still reported
partial analysis. The pointer table supplies 300 of the scored
entries in each input, so this result depends heavily on one discovery
pattern. The tools also run different analyzer sets. These numbers cannot
establish general accuracy, semantic equivalence or a speed advantage.

## Remaining cases to investigate

- In the two optimized stripped builds, `bench_dense_switch.cold` and
  `bench_after_noreturn.cold` count as separate entries in the symbol oracle.
  Conditional branches can reach these fragments as part of their owners.
  A branch into a separate unwind range alone cannot prove a callable entry.
- The [exception reader](analysis.md#elf-exception-metadata) covers local
  landing pads. Cross-frame unwinding, catch type selection and cleanup
  ordering still require manual inspection.
- No-return chains beyond two wrappers, loaded function pointers and
  graphs with unresolved computed jumps can still lose references.
- Extend the oracle with an independently compiled case whenever a mismatch
  is reproducible. Include a nearby negative example, check stripped and
  unstripped behavior, and keep compiled binaries outside source control.
