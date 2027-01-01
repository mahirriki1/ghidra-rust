# <img src="docs/images/ghidra-rust-logo.svg" width="40" height="40" alt="Ghidra Rust logo"> Ghidra Rust

Ghidra Rust is an early-alpha desktop for binary analysis. Open a
program to browse its disassembly, control-flow graphs, and C-like pseudocode
side by side. The native app uses a Ghidra-derived decompiler and runs without
Java or Python.

![Function graph with linked instruction and pseudocode selection](docs/images/desktop-selection-sync.png)

## Quick start

Download the Linux x64 tarball or Windows x64 ZIP and run the desktop executable.
The archives also include a headless console tool. [GitHub Releases](https://github.com/mahirriki1/ghidra-rust/releases)

- **Linux x64** requires OpenGL, bubblewrap, and working unprivileged user
  namespaces. [Linux setup](docs/linux.md)
- **Windows x64** requires an OpenGL driver and local drives. The analysis
  worker has resource limits but can access the filesystem and network. Use
  trusted binaries. [Windows setup](docs/windows.md)

Choose **Open binary** or drop a file into the window. In **Analyze binary?**,
choose function discovery, strings, and optionally FindCrypt. You can keep
browsing while analysis runs or start it again from **Analysis → Auto analyze…**.

Open a function from the Functions list. Click an instruction or mapped
pseudocode to highlight its counterpart. Double-click a resolved call to
follow it, and use Back to return.

In the Decompiler, **Pin** keeps up to eight functions within reach.
Select a variable to highlight its uses, fold a block with its gutter arrow,
or right-click an integer to change how it is displayed. **Evidence** shows
stack and field accesses, possible indirect calls and C++ table candidates.
[Working with pseudocode](docs/decompiler.md)

The Decompiler shows inferred code first and can update it in place with
a checked DWARF or PDB prototype. For PE files, choose a local symbol file
with **Analysis → Load PDB…**. The worker checks its CodeView GUID and age.
Turn optional prototype recovery off with **Analysis → Use debug info**.
[Debug information](docs/analysis.md#debug-information)

Open the **command palette** with `Ctrl+Shift+P`. Use **View** to change
shortcuts, pin a decompiler tab, or save a pane arrangement. Up to four
programs can stay open with separate histories, annotations and analysis.
Use **Analysis → Compare programs…** for byte and function-name differences.
[Desktop workspaces](docs/desktop-workspaces.md) · [Search extensions](docs/desktop-extensions.md)

Hover over a toolbar icon for its name and shortcut. Use the sidebar icon
to give the listing more space. **Recent** in the Functions pane limits
the filtered list to the last 32 distinct functions viewed in this binary,
newest first. Turn it off to return to the full, sortable inventory.

On Linux and Windows x64, the pencil, bug and clock switch between
**Analysis**, **Debug** and **Timeline**. **Debug** opens an experimental local debugger.
Launch a trusted executable by absolute path or attach to a permitted PID.
Switching to Analysis hides the inspector and leaves the session controls
and stepping shortcuts active. **Session** shows threads, stack frames
and breakpoints. Choose **Browser** to bring back the trees and functions.
The lower inspector opens on **Registers**. Its filter shows changed
registers only. Previous values and watch deltas compare consecutive
observed stops in the same thread and frame. Wide inspectors also show
watches beside registers. Use the overflow menu for tabs that do not fit.
Use **Live listing** to set breakpoints with `F9`, then inspect registers,
memory, threads and stack frames at a stop. **Map** shows mapped regions.
**Watches** evaluates bounded expressions. **Edits** previews register and
private memory changes before applying them to the stopped process. Live
changes can crash the target and have no undo. They are never saved to the
binary or project. Open the same executable and enable
**Follow RIP** to synchronize the listing, graph and mapped pseudocode.
Targets run with your permissions. Linux uses GDB and Windows uses the native debug API.
[Linux debugger](docs/linux.md#local-debugging) · [Windows debugger](docs/windows.md#local-debugging)

While paused on frame 0, choose the red circle to record stops. The read-only
**Timeline** compares registers, selected memory, call stacks and modules.
Verify coverage against an open binary to see sampled instructions and blocks.
Export to a new `.grtrace` file to compare runs later. These files can contain
sensitive data and are unencrypted. [Recording and comparing stops](docs/tracing.md)

## What you can open

Linked executables and shared libraries need file-backed executable sections.
Opening a file for static analysis never executes it.

| Input | Supported architectures |
| --- | --- |
| ELF | x86, x86-64 and little-endian AArch64 with a 64-bit ABI. Experimental ARM EABI5 and Thumb, RV32 ILP32D and RV64 LP64D with RVC, MIPS32 O32 in either byte order, PowerPC32 BE SysV and PowerPC64 LE ELFv2 |
| PE | x86, x86-64, Windows ARM64 PE32+ |
| Mach-O | x86, x86-64, arm64, arm64v8 and selected arm64e images, including individual universal slices |
| Relocatable ELF or COFF | Little-endian x86, x86-64 and AArch64 objects with supported relocations, plus RV32D and RV64D ELF objects with RVC |
| Raw firmware | Explicit code and data regions using a supported ELF processor model |
| Managed inspection | JVM class files and IL-only .NET PE, read-only bytecode and metadata |

Choose **File > Open with loader** to configure a firmware map, pick a
universal slice or inspect a managed file. Save a project to preserve an
explicit map or slice. Managed inspection has no pseudocode or project editor.

See the architecture guide for exclusions and platform validation.
[Architecture coverage](docs/architectures.md)

## Default keyboard shortcuts

| Key | Action |
| --- | --- |
| `F1` | Show active shortcuts |
| `Ctrl+Shift+P` | Search commands |
| `Ctrl+O` / `Ctrl+Shift+O` | Open binary / project |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Previous / next program |
| `Ctrl+W` | Close the current program |
| `Space` | Switch between Listing and Function Graph |
| `G` | Go to an address, exact name, or file offset |
| `X` | Show references to the selected target |
| `S` / `Ctrl+F` | Search memory / loaded program text |
| `L` / `;` | Rename / edit a comment |
| `Alt+Left` / `Alt+Right` | Go back / forward |
| `Ctrl+T` | Open the Data Type Manager |
| `T` | Set or clear the type of a decompiler variable or a data address |
| `Ctrl+S` / `Ctrl+Z` | Save a project / undo the last project edit |
| `Ctrl+Y` / `Ctrl+Shift+Z` | Redo a project edit |

The Listing starts in **Program** scope. Choose **Function** in its title row
to focus on one function. Right-click an instruction, function header or
undefined row to edit the listing. For an exact byte range, select it in
**Hex / Memory Map** and choose **Edit listing…**. You can disassemble,
preview an encoded string or a pointer table, define arrays of project
types, clear data, and create, resize or remove functions. The desktop
refreshes references for affected functions in the background.
[Editing the listing](docs/analysis.md#editing-the-listing) ·
[Desktop workflows](docs/analysis.md#desktop-workflows)

## Projects

Use **View → Data Type Manager** to create structures, unions, enums,
typedefs, function types and forward declarations. Inspect field offsets,
alignment and padding for the open binary, then **Apply**. Select a local
variable, parameter, mapped global or data address and press **T** to use
the definition.
For example, applying a pointer to a structure can turn pointer arithmetic
into named field accesses. Save the project to keep these assignments.
[Editing data types](docs/analysis.md#data-type-manager)

In the manager, choose **Import…** to review DWARF or PDB records, local C
declarations, a versioned `.grtypes` library or built-in collections for C,
Linux, ELF, Mach-O and Windows. Optional C preprocessing can resolve includes
among the files you select. Check the layouts and conflicts before applying
the batch. **Export…** saves reusable definitions with their dependencies.
Imported types remain editable even after you move the source files.

Use **Signature…** in the Decompiler to edit the return type, ordered
parameters and calling convention. Choose a project type or copy a saved
function definition, then inspect register and stack storage before applying.
The worker reanalyzes known direct callers with the new prototype. **T** on
a parameter changes only its type inside that function.
[Editing prototypes](docs/analysis.md#function-prototypes)

A `.grproj` project stores annotations, types, listing edits and selected analysis results.
It includes the binary by default. For an external-binary project, select the
matching binary when you reopen it. Reopened results show **Saved analysis**
until recomputed. Open projects only from trusted sources because SQLite
parses them in the desktop process. [Projects](docs/analysis.md#project-formats-and-saved-analysis)

## Guides

Browse the full guide set online if you are reading from a portable archive.
[Project documentation](https://github.com/mahirriki1/ghidra-rust/tree/main/docs)

| If you want to… | Read |
| --- | --- |
| Configure the desktop or compare open programs | [Desktop workspaces](docs/desktop-workspaces.md) |
| Add a named search to the palette | [Search extension API v1](docs/desktop-extensions.md) |
| Analyze without a desktop window | [Headless API](docs/headless.md) |
| Preview and edit listing definitions from the console | [Headless listing edits](docs/headless-listing.md) |
| Understand what discovery can recover | [Analysis coverage](docs/analysis.md) |
| Import C headers or share project types | [Type imports and libraries](docs/type-imports.md) |
| Check static analysis against source fixtures | [Correctness tests and Ghidra comparison](docs/analysis-correctness.md) |
| Interpret C++, Rust, or MSVC names | [Demangled display names](docs/demangling.md) |
| Decode bytes or identify crypto constants | [Decode and FindCrypt](docs/crypto-signatures.md) |
| Check performance or compare results with Ghidra | [Analysis measurements](docs/analysis-performance.md) |
| Build, package, or update the app | [Release workflow](docs/releases.md) |

## Build from source

Use Rust 1.98.1, a native C/C++ toolchain, and an OpenGL-capable desktop.
Platform setup and local checks are in the [Linux guide](docs/linux.md) and the
[Windows guide](docs/windows.md).

```sh
cargo run --release --locked
```

Run tests with `cargo test --locked --features test-hooks`. The test-only
feature adds worker fault hooks, and packaging refuses builds that include it.
See the repository guidance before contributing. [AGENTS.md](AGENTS.md)

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
