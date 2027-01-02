# <img src="docs/images/ghidra-rust-logo.svg" width="40" height="40" alt=""> Ghidra Rust

Ghidra Rust is an early-alpha reverse engineering desktop for **Windows and Linux x64**.
Follow a call from C-like pseudocode to the instructions behind it, inspect the
control-flow graph, and save your findings in a project. The native Rust app
uses a Ghidra-derived decompiler and runs without Java or Python.

[Download a release](https://github.com/mahirriki1/ghidra-rust/releases) ·
[Quick start](#quick-start) · [Supported binaries](#what-you-can-open) ·
[Analysis API](#analysis-api) · [Build from source](#build-from-source)

![A selected instruction in the function graph highlights the corresponding expression in the decompiler](docs/images/desktop-selection-sync.png)

## Quick start

Download and extract the portable archive for your system. It includes the
desktop, a console tool for the [analysis API](#analysis-api), and setup guides.
Some features on GitHub's `main` branch may be newer than the latest release.

| Host | Run from the extracted folder | Requirements |
| --- | --- | --- |
| [Windows x64](docs/windows.md) | Double-click `ghidra-rust.exe` | Windows 10 or newer, OpenGL driver, local drives |
| [Linux x64](docs/linux.md) | Run `./ghidra-rust` | glibc, X11 or Wayland, OpenGL, bubblewrap and working unprivileged user namespaces |

**Start with a binary you trust.** Static analysis does not execute the input.
Linux isolates the analysis worker with bubblewrap. On [Windows x64](docs/windows.md#build-and-launch),
the desktop and headless controller use a disposable AppContainer for
analysis, with read handles for selected files and no network capabilities.
They also isolate SQLite when opening projects. Use trusted projects on
both systems. The host processes returned data and Linux opens SQLite directly.
[Resource limits and trust boundaries](docs/analysis.md#resource-limits-and-trust-boundaries)

### Explore your first function

1. Press `Ctrl+O` or drop a binary into the window. In **Analyze binary?**,
   leave function discovery and strings enabled. You can browse while they
   run. To repeat the scans or add FindCrypt, choose **Analysis → Auto analyze…**.
2. Choose a function in **Functions**. Press `Space` to switch between
   **Listing** and **Function Graph**. Click an instruction or a mapped
   expression to highlight its counterpart. Some instructions have no
   corresponding pseudocode.
3. Double-click a resolved call to follow it. Press `Alt+Left` to return.
   Use **Pin** in the Decompiler to keep up to eight functions handy.
4. Select a function or local and press `L` to rename it. Use `;` to add
   a comment at an address. Press `Ctrl+S` to save a [project](#projects).

Press `F1` for active shortcuts or `Ctrl+Shift+P` to search commands.
Use **File → Autosave and recovery…** to manage recovery copies.
See the [analyst workflow](docs/analyst-workflow.md) for inline comments,
annotation transfers and importing Ghidra XML or projects.

## What you can open

The host running Ghidra Rust and the architecture of the file can differ.
The default input limit is **256 MiB**. Native analysis requires file-backed code.

| Input | Supported architectures |
| --- | --- |
| Linked ELF | x86, x86-64, little-endian AArch64 with a 64-bit ABI, little-endian RV32 ILP32D and RV64 LP64D with compressed instructions (RVC) |
| Experimental ELF | Little-endian ARM EABI5 (ARM and Thumb), MIPS32 O32 in either byte order, big-endian PowerPC32 SysV and little-endian PowerPC64 ELFv2 |
| PE | x86, x86-64, Windows ARM64 PE32+ |
| Mach-O | x86, x86-64, arm64, arm64v8 and selected arm64e images, including individual universal slices |
| Single ELF or COFF object | Little-endian x86, x86-64 and AArch64 with supported relocations. ELF also supports the RISC-V variants above |
| Raw firmware | Explicit code and data regions using a supported ELF processor model |
| Managed inspection | JVM class files and IL-only .NET PE, read-only bytecode and metadata |

Choose **File → Open with loader…** to configure a firmware map, pick a
slice from a universal Mach-O file or inspect managed bytecode. Saving a
project preserves the map or slice selection. Managed inspection has no
pseudocode or project editor.

The supported RISC-V models allow type and signature editing. These editors
are unavailable for ARM32, MIPS and PowerPC.
[Architecture details and exclusions](docs/architectures.md)

## Check the decompiler's reasoning

Open **Evidence → Function** in the Decompiler. Select an operation address
to inspect the instruction that supports a suggestion. Select a variable to
highlight its uses, even across folded blocks.

- **Indirect calls.** Right-click a mapped call and choose **Go to inferred
  target** when available. Following a candidate leaves the call indirect
  and creates no direct cross-reference.
- **Variables and layouts.** On x86-64, inspect separate uses of a reused
  stack slot, array patterns, and possible structure fields. Review a
  suggested local name before accepting it. Use **Draft…** on a candidate
  layout to check field offsets and gaps before creating a type.
- **C++ methods.** Choose **Evidence → C++ tables → Find C++ tables**.
  On supported x86-64 ELF and MSVC PE images, compare a virtual method
  with its parent slot. A different address can point to a small forwarding
  function, so it does not prove an override.

For a walkthrough, see [Working with pseudocode][decompiler]. To revisit
older saved results with the current engine, choose **Analysis → Refresh function**.

## Projects

A `.grproj` stores annotations, types, listing edits and selected analysis
results. It includes the binary by default. Turn off **File → Include binary
in project** to store it separately. When reopening an external project,
select the matching binary so the app can check its SHA-256. **Saved analysis**
marks cached results until they are recomputed. [Project formats and saved analysis](docs/analysis.md#project-formats-and-saved-analysis)

For larger inventories, save the project and choose **Analysis → Project index…**.
You can resume an interrupted pass, search saved disassembly or pseudocode,
and follow indexed references. [Large projects and resource limits](docs/large-analysis.md)

| Task | Where to start |
| --- | --- |
| [Edit the listing](docs/analysis.md#editing-the-listing) | Right-click a listing row or select bytes in **Hex / Memory Map** and choose **Edit listing…**. Disassemble, define strings, pointer tables or arrays, and adjust function boundaries. |
| [Create and apply types](docs/analysis.md#data-type-manager) | Press `Ctrl+T` to inspect field offsets, alignment and padding. After creating a type, select a variable or data address and press `T` to assign it. |
| [Share definitions][imports] | In **Data Type Manager**, choose **Import…** to review C declarations, DWARF, PDB, built-in collections or a `.grtypes` library. **Export…** includes dependencies. |
| [Edit a function prototype](docs/analysis.md#function-prototypes) | Choose **Signature…** in the Decompiler. Check parameter order, calling convention and storage before applying. Known direct callers use the new prototype on reanalysis. |
| [Use debug information](docs/analysis.md#debug-information) | For PE, choose **Analysis → Load PDB…**. The worker checks the CodeView GUID and age. Explicit signatures take precedence over debug information. |
| [Compare programs][workspaces] | Keep up to four programs open with separate histories and edits. Choose **Analysis → Compare programs…** to compare file bytes, sections, function names and entry bytes. |

On x86-64 ELF and PE, **Signature…** also supports a fixed prefix for
variadic functions or explicit argument registers for eligible integer and
pointer parameters. Older readers reject signatures that use these modes.

## Analysis console

Press **Ctrl + backtick** or select the terminal icon to open the
[analysis console](docs/analysis-console.md). Try `function`, `calls` or
`strings`, then follow an address back into the program. The default
Native prompt needs no interpreter. An optional Python session runs local
code with your account’s permissions and requires separate approval.

## Debugging and traces

The experimental **Debug** tool can launch or attach to a local x86-64 process using
[GDB on Linux](docs/linux.md#local-debugging) or the
[native Windows debug API](docs/windows.md#local-debugging).
**Only launch trusted targets.** They run with your permissions.
Live register and memory edits can crash the process and have no undo.

At a stop, **Disassembly**, registers, watches, memory and the call stack
share one workspace. Click the gutter or press `F9` on a selected instruction
to toggle a breakpoint. The red count opens breakpoint management. Hover
over a toolbar icon for its action and shortcut.

Open the same executable and enable **Follow RIP** to see verified static
pseudocode. On narrow windows, switch between **Disassembly** and **Decompiler**
using the tabs. The layout menu also offers a code-only view and **Classic**.
Use the **…** menu for output, memory maps and live edits.

While paused on frame 0, choose **Record paused stops…**. The read-only
**Timeline** compares captured states. Select a marker on the bottom rail
to inspect that recorded stop without rewinding execution.
Exported `.grtrace` files are unencrypted and can contain sensitive data.
[Recording and comparing stops](docs/tracing.md)

## Desktop extensions

Use the puzzle button to open **Decode** or **FindCrypt** on demand.
Choose **Pin** on either tab to keep it visible. Open **Manage extensions…**
or **Search → Extensions…** to enable tools and browse their commands.
Use **String Lens** to inspect loaded references, review proposed data
labels and apply a selection as one undoable edit. Pin frequent commands
in the palette. Search packages remain data-only. External analyzers run
only after you select and trust a local executable for that run. They have
your OS permissions. See [extensions and scripting][extensions] for the
Rust and optional Python examples.

## Analysis API

Use the analysis API to inspect binaries and projects from scripts. The
`ghidra-rust-headless` tool runs without a window. It reads one JSON request
per line from standard input and writes each reply to standard output.

To inspect a trusted binary, run `./ghidra-rust-headless --binary ./program`
on Linux or `.\ghidra-rust-headless.exe --binary .\program.exe` in PowerShell.
Replace the example path with your own, then enter this line and press Enter.

```json
{"api_version":1,"id":1,"command":{"kind":"info"}}
```

The reply includes image metadata and known functions. Increase the request
ID with each command. Close standard input to end the session. See the
[API reference](docs/headless.md) for project checkpoints and
[listing edits][listing] for the opt-in v2 commands.

## Default keyboard shortcuts

| Key | Action |
| --- | --- |
| `F1` / `Ctrl+Shift+P` | Show active shortcuts / search commands |
| `Ctrl+O` / `Ctrl+Shift+O` | Open binary / project |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Previous / next program |
| `Ctrl+W` | Close the current program |
| `Space` | Switch between Listing and Function Graph |
| `G` / `X` | Go to an address, exact name or file offset / show references |
| `S` / `Ctrl+F` | Search memory / loaded program text |
| `L` / `;` | Rename / edit a comment |
| `Alt+Left` / `Alt+Right` | Go back / forward |
| `Ctrl+T` / `T` | Open the Data Type Manager / assign or clear a type |
| `Ctrl+S` / `Ctrl+Z` | Save a project / undo the last project edit |
| `Ctrl+Y` / `Ctrl+Shift+Z` | Redo a project edit |

## Guides

- [Analysis coverage](docs/analysis.md) · [Demangled names][names] · [Decode and FindCrypt](docs/crypto-signatures.md)
- [Desktop layouts and shortcuts][workspaces] · [Extensions and scripting][extensions]
- [Correctness checks and Ghidra comparisons][correctness] · [Analysis benchmarks][performance] · [Windows desktop measurements][native]

## Build from source

Use Rust 1.98.1, a native C/C++ toolchain and an OpenGL-capable desktop.
Install the [Linux build dependencies](docs/releases.md#repeatable-local-builds)
or set up [Windows with x64 MSVC and the Windows SDK](docs/windows.md#reproduce-the-windows-checks-and-portable-zip).
Run this command from the repository root to start the desktop.

```sh
cargo run --release --locked
```

Run local tests with `cargo test --locked --features test-hooks`. Never
distribute a build with test hooks enabled. See the [contributor guide][agents]
and [build and packaging instructions](docs/releases.md).

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

[decompiler]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/decompiler.md
[imports]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/type-imports.md
[workspaces]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/desktop-workspaces.md
[listing]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/headless-listing.md
[names]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/demangling.md
[extensions]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/desktop-extensions.md
[correctness]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/analysis-correctness.md
[performance]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/analysis-performance.md
[native]: https://github.com/mahirriki1/ghidra-rust/blob/main/docs/native-performance-results.md
[agents]: https://github.com/mahirriki1/ghidra-rust/blob/main/AGENTS.md
