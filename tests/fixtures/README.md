# Analysis fixtures

These original fixtures exercise the loader and worker. Build generated files
under ignored `target/` or a temporary directory. Open them for analysis
without running them.

## Desktop smoke test

On Linux x86-64, build the C fixture from the repository root.

```sh
gcc -g -O0 -fno-inline -fno-pie -no-pie tests/fixtures/sample.c -o /tmp/ghidra-rust-sample
```

On Windows, the native build script compiles the same source into
`target\windows-fixture\sample.exe`. [Windows build steps](../../docs/windows.md#reproduce-the-windows-checks-and-portable-zip)

Open the resulting file. Check these behaviors in the desktop.

1. Find `main`, `branch_loop`, and `decode_xor` in Functions. Open
   `branch_loop` and check its conditional edges and loop.
2. Select mapped instructions and pseudocode in both directions. Follow a
   resolved call and return with Back. Rename a function, add a comment,
   and check Undo.
3. Decode `aGVsbG8gcmV2ZXJzZXI=` as Base64 to get `hello reverser`. Select
   six bytes at `xor_message` and decode with key `hex:2a` to get `secret`.
   FindCrypt should report the AES S-box prefix at `aes_sbox_prefix`.
4. After discovery, check that **X** on the `address taken` string lists
   `remember_label`, and on the Base64 string lists `main`.
5. Save and reopen an embedded project, then try an external-binary project.
   Check annotations, selection, and **Saved analysis** provenance. Verify
   the input's SHA-256 stays the same and the worker exits with the app.

## Type imports

With the same fixture open, use **Data Type Manager → Import…**. Add
[`shared.h`](type_import/shared.h) before [`frame.h`](type_import/frame.h).
Inspect the include notice, select only `Queue`, and update the preview.
The dependencies include `Frame`, `Ticket` and `Visitor`. Check the packed
`Frame` offsets against [the C11 assertions](type_import/layout.c).
Apply the batch, undo and redo it, then save and reopen the project.
Check the **Source** history and export `Queue` to a new library.
Import it into a second project with the same ABI and reimport it to
check for duplicate definitions.

Adding [`unsupported.h`](type_import/unsupported.h) should diagnose its
conditional directive without installing `NeverPublish`. Adding `frame.h`
alone to an empty project should report the missing `Ticket` declaration.

With **Preprocess selected headers** on, add
[selected.h](type_import/selected.h) and [slot.h](type_import/slot.h) in
that order. Leave the paste box empty. Compare the field offsets to the
[target-specific example](../../docs/type-imports.md#preprocess-selected-headers).
Removing the second file should produce a missing include diagnostic.

The `headless` integration suite checks that a local variable assigned the
imported `Ticket` alias uses that name in fresh worker pseudocode. With an
OpenGL desktop available, run the same project through the native navigation,
selection, refresh, save/reopen and worker restart scenario. On Windows set
`GHIDRA_RUST_TEST_PE` to the compiled `sample.exe` above.

```sh
cargo test --locked --features capture --test headless type_import::desktop_reopens -- --ignored --nocapture
```

## Debug records

[debug_records.cpp](debug_records.cpp) is an original freestanding
declaration fixture. Inspect it with the worker. It has no application
startup routine and must never be launched as a program. The Windows build
script supplies the following paths to [debug_records.rs](../debug_records.rs).

| Variable | Fixture |
| --- | --- |
| `GHIDRA_RUST_TEST_RECORDS` | MSVC x64 DLL built with `/Z7` and linked with `/debug:full` |
| `GHIDRA_RUST_TEST_RECORDS_PDB` | Matching MSF 7 PDB |
| `GHIDRA_RUST_TEST_RECORDS_DWARF` | Clang DWARF 4 x64 PE DLL |
| `GHIDRA_RUST_TEST_RECORDS_X86` | Clang x86 PE DLL and matching same-stem PDB |
| `GHIDRA_RUST_TEST_RECORDS_ARM64` | Clang ARM64 PE DLL and matching same-stem PDB |
| `GHIDRA_RUST_TEST_RECORDS_ELF` | Clang DWARF 5 x86-64 ELF |
| `GHIDRA_RUST_TEST_X64_MACHO` | Linked x86-64 Mach-O image, with the original object at `<image>.o` |

The compile-only [Windows layout checks](windows_context.cpp) use
`sizeof`, `alignof` and `offsetof` with the installed Windows SDK for
register contexts, exception and memory records and PE headers. The
Windows build script runs the x64 MSVC check when tests are enabled.
To run it separately in an x64 MSVC developer prompt, use
`cl /nologo /std:c++17 /Zs tests\fixtures\windows_context.cpp`.
Clang can also check the i686, x86_64 and aarch64 Windows targets with
`--target=<arch>-pc-windows-msvc -std=c++17 -fsyntax-only`.
The SDK is independent of the imported models. No test needs to compile
analyst-supplied headers.

The [mixed PE test](../support/mixed_debug_pe.rs) adds a synthetic DWARF
unit to a temporary copy of the MSVC fixture. It uses the actual
`plus_weight` export address with different parameter names to test
prototype precedence. The two sources supply conflicting `Link`
definitions to exercise renaming and independent provenance after saving.

The Mach-O test constructs a type-only dSYM from that object and the
image UUID. Its debug addresses are unlinked. The test checks layouts,
identity rejection and project replay without asserting a function mapping.
Linux x86-64 also builds the source with G++ and DWARF 4 and 5.

On Windows try the DLL with and without the PDB. A matching selection
should make `plus_weight` available under **Analysis** debug information.
Open **Data Type Manager → Import… → Debug info**. Review `Packet`
(40 bytes, `head` at 16, `bytes` at 24), `Packed` (5 bytes), bit ranges
in `Flags` and the recursive `Queue` and `Link` pointers. Import and
undo the selection. Reapply it, save and reopen without the PDB. The
copied types and their source hashes should remain. Run `cargo test
--locked --test debug_records` with the corresponding variables to
exercise damaged companions and stale requests.
[Import workflow and limits](../../docs/type-imports.md)

For a repeatable native desktop check, set `GHIDRA_RUST_TEST_RECORDS`
and `GHIDRA_RUST_TEST_RECORDS_PDB` to the original MSVC DLL and its
matching PDB. The test checks the saved source history and input hashes,
then removes the temporary project and screenshot.

```sh
cargo test --locked --features capture --test headless type_import::desktop_imports_selected_pdb -- --ignored --nocapture
```

To retain the screenshot, build with `cargo build --locked --features
capture`. Run the application with the original MSVC DLL as its argument
and these variables set to absolute paths in a disposable directory.

| Variable | Value |
| --- | --- |
| `GHIDRA_RUST_CAPTURE_PDB_CHECK` | Matching local PDB for the DLL |
| `GHIDRA_RUST_CAPTURE_PROJECT` | New file ending in `.grproj` |
| `GHIDRA_RUST_CAPTURE_TO` | New `.ppm` image |

The check submits the path through the in-app chooser and navigates to
`plus_weight`. It verifies instruction and pseudocode selection, applies
the review, tests undo and redo, and reopens an embedded project without
reselecting the PDB. Look for `native debug import check passed` on stderr
and a screenshot of the reopened Data Type Manager. This scenario is
compiled only with the developer capture feature.

## Worker integration

The Linux build script exercises the direct protocol and the production
bubblewrap client. It requires working unprivileged namespaces. The Linux
integration compares direct-call addresses and targets with GNU objdump.

The Windows build script sets `GHIDRA_RUST_TEST_PE` for the native PE worker
test in debug and release. Run that integration separately by pointing the
variable at the built fixture. Without it, the PE check skips.

```powershell
$env:GHIDRA_RUST_TEST_PE = (Resolve-Path target/windows-fixture/sample.exe).Path
cargo test --locked --target x86_64-pc-windows-msvc --test windows_worker
cargo test --release --locked --target x86_64-pc-windows-msvc --test windows_worker
```

### Static analysis correctness

The [correctness corpus](../../docs/analysis-correctness.md) exercises
cross-block data references, nested switch tables, exception metadata and
no-return inference using [original C, C++ and assembly](correctness/).
The worker reads the compiled binaries without running them.

### Function prototypes

`prototype_abi.c` is an original freestanding fixture. The storage tests
compile x86, x64 and ARM64 objects with Clang. The desktop and headless
tests analyze linked images, including calls made before the callee is
first displayed. Linux uses GCC for the linked x86 and x64 ELF fixtures.
The Windows build script supplies `GHIDRA_RUST_TEST_PROTOTYPE_CLANG` and
`GHIDRA_RUST_TEST_PROTOTYPE_LINK` with paths to `clang.exe` and
`lld-link.exe`. Set both for direct Windows test runs. When `ld.lld.exe`
is available alongside `lld-link.exe`, Windows workers also analyze linked
ELF callers for System V, Microsoft x64 and i386 regparm. Compiled fixture
tests skip on Windows when the compiler variable is absent.

For a desktop check, open a linked x64 build of this fixture. Create a
structure with two 32-bit signed fields named `reading` and `adjustment`.
Give `next_meter` a pointer to that structure as its return and first
parameter, followed by a signed 32-bit index. Check the storage preview
and apply. In `read_next`, check the field names and hover over the direct
call. Save and reopen the project, rename a field in the manager, then
refresh the caller and check the updated name.

## Optional large PE

Put a trusted PE under ignored `target/local-input`. Set
`GHIDRA_RUST_TEST_LARGE_PE` to the copy and run:

```sh
cargo test --release --locked --test large_pe -- --ignored --nocapture
```

On Windows, add `--target x86_64-pc-windows-msvc` before `--`. Set
`GHIDRA_RUST_TEST_FUNCTION` to a hexadecimal function entry or
`GHIDRA_RUST_TEST_IMPORT` to an expected imported name when needed.
Temporary projects stay under `target/large-pe-test`.

## Demangling backend

`demangle.rs`, `demangle.cpp`, and `demangle_msvc.cpp` test compiler-generated
symbols, including Rust v0, C++ overloads and templates, and MSVC names.
The backend tests inspect object symbols directly. Linked
`demangle_program.cpp` and `demangle_program.rs` cover worker display names.
Linux uses G++ and rustc. The Windows build script sets
`GHIDRA_RUST_TEST_PE_CPP` for the MSVC DLL fixture.
[Display-name behavior](../../docs/demangling.md)

## Differential corpus

`differential/corpus.c` and `differential/many_functions.c` cover switches,
calls, no-return cases, globals, strings, and a 300-function pointer table.
The benchmark builds GCC `-O0` and `-O2`, PIE and non-PIE, with stripped
copies. It records which constructs survived compilation.
[Differential benchmark](../../docs/analysis-performance.md#differential-comparison-with-ghidra)

Other focused x86-64 fixtures include:

| Source | Coverage |
| --- | --- |
| `switch.c` | A recoverable jump table and an unresolved computed jump |
| `callbacks.c` | Function-start pattern recovery in stripped builds |
| `noreturn.c` | Terminating calls and adjacent code |
| `pointer-tables.S` | Valid and rejected pointer-table candidates and batch boundaries |
| `linkage.c` | ELF imports, exports, and immutable snapshot handling |

## AArch64

`aarch64.S` supplies instruction words for minimal ELF, ARM64 PE32+, and
baseline arm64 Mach-O files. `arm64-pe.S` adds PE runtime records and an
import veneer. No cross compiler or emulator is required. The unknown jump
in `fixture_indirect` is expected to remain unresolved.

```sh
cargo test --locked --test aarch64
```

See the input ABI limits before interpreting results.
[Architecture coverage](../../docs/architectures.md)

## Type layout oracle

`type_layouts/corpus.c` (C11) and `type_layouts/enums.c` (fixed-underlying
enums: C23 for GCC/Clang, C++17 for `cl`) are generated from the corpora in
`tests/type_layouts.rs`; never edit them or the expectation files by hand.
Records using a compiler-specific spelling (GNU `packed`, under-aligned
typedefs) are declared only for the targets that have it. Unnamed aggregate
members are emitted inline as anonymous structs or unions, and only in
unpacked, unaligned containers so the inline body cannot pick up a
`#pragma pack`. Each `<target>.txt` (and `enums/<target>.txt`) is the authority for one
ABI: sizes, alignments, named member offsets and bitfield bit positions, plus
Clang-only rows (`name.#i`) for unnamed nonzero bitfields. Every file records
its compiler, version, target, flags, suite and the SHA-256 of its source; a
stale file fails `cargo test --test type_layouts`.

- x86 and x64 Windows authorities are native `cl` runtime dumps. Regenerate
  them on Windows in the matching Visual Studio developer shell with
  `scripts/regenerate-type-layouts-msvc.ps1 -Arch x64` or `-Arch x86`.
  Clang's MS emulation for these targets is kept as `clang/<target>.txt`;
  `divergences.txt` lists, with reasons, the records where the two compilers
  disagree, and the test fails on any other difference. Both native files
  are required: a missing one fails the offline test. Every manifest group
  must name a suite (`c11`, `enums`) and a target whose authority is native
  `cl`; anything else, a malformed line or a duplicate entry fails.
- Every other authority, including the provisional ARM64 Windows file until
  a native ARM64 `cl` dump exists, and the `clang/` companions, come from
  Clang record-layout dumps. Regenerate them, and the C sources, with
  `scripts/regenerate-type-layouts.sh`; it never writes `cl` files.

`cargo test --test type_layouts` compares the layout port with every
authority. Set `GHIDRA_RUST_LAYOUT_ORACLE=1` to also run the local compilers:
the Clang targets, native `gcc` and `gcc -m32` on Linux (skipped with a
reason unless a probe builds and runs; `GHIDRA_RUST_REQUIRE_GCC_M32=1`
requires it), or `cl` on Windows, which must run in a developer shell and
builds and runs each `TL_DUMP` program.
