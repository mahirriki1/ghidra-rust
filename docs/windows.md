# Windows x64

## Run the prebuilt EXE

Download `ghidra-rust-VERSION-windows-x64.exe` or extract the portable ZIP and
double-click `ghidra-rust.exe`. Use a local Windows 10 or newer x64 desktop
with an OpenGL driver. The EXE is unsigned. Download it from a trusted source and use the
adjacent `.sha256` file to check the download.
[GitHub Releases](https://github.com/mahirriki1/ghidra-rust/releases)

Put the app, inputs, projects, and temp folder on local drives with working
file IDs. NTFS is recommended. The file chooser supports spaces and Unicode.
Press **Ctrl+L** to type a path. UNC shares, mapped network drives, alternate
data streams, and device paths are unsupported.

## Native desktop regression

Use a Windows x64 desktop and an original PE built from
[the sample fixture](../tests/fixtures/sample.c) with the exported
`branch_loop` function. Set `GHIDRA_RUST_TEST_PE` to the absolute PE path
and run the following from a native x64 MSVC development shell.

```powershell
cargo build --locked --features test-hooks
cargo test --locked --lib --features test-hooks native_windows_palette_selection_projects_and_layouts -- --ignored --test-threads=1
```

If the test executable is in a custom location, set
`GHIDRA_RUST_TEST_WORKER` to the matching built application first.
The ignored check opens its own Glow viewport and sends pointer and keyboard
events to its own egui controls. It drags the Decompiler title below the
listing, saves a preset, and rebinds the command palette to `Ctrl+K` in a
private settings file. It selects temporary files through a test-only
chooser hook and uses real analysis workers and save jobs. It checks two-way selection,
program isolation, an unsaved-close cancellation, and a rejected save over a
hard link to the other open input. It checks embedded and external projects,
a reviewed extension search, image, section and open-function comparison,
and on-disk desktop settings. The analyst portion clicks a mapped
pseudocode glyph, verifies the comment shortcut on a Hex byte, edits
comment kinds and markings, renders detached Decompiler and
Annotations viewports, opens history and saves a named
syntax palette. It reviews and undoes a structural transfer, imports a
comment from an original XML fixture, then advances the recovery timer
and reopens an embedded copy as an unsaved program. The test then opens
an RV64 ELF and an AArch64 v9 project with the same image base alongside
both PE projects. This
exercises the four-program limit, halfword-aligned selection, per-tab pins,
undo and redo, closing and reopening RV64, and saving an imported typedef,
prototype and listing definition. The worker analyzes both ELF fixtures as
data. The test sends no OS-level input.
The separate loader check uses the [architecture fixtures](../tests/fixtures/architectures/README.md)
including both managed inputs. Set `GHIDRA_RUST_TEST_ARCHITECTURES` to
their output directory, keep the same built worker and run this in its
own test process.

```powershell
cargo test --locked --lib --features test-hooks native_windows_firmware_slices_and_managed_inspection -- --ignored --test-threads=1
```

The test opens a raw Thumb map and two slices of the same Mach-O file.
It exercises instruction selection, the graph, embedded and external
project saves, and managed method inspection in a private viewport.

Never distribute a test-hooks build.

### Native project checks

Use a dedicated Windows x64 desktop. Build with
`cargo build --locked --features capture`. Run one scenario per process,
starting from a clean set of `GHIDRA_RUST_CAPTURE_*` variables. Set
`GHIDRA_RUST_CAPTURE_TO` to a new absolute `.ppm` path, and choose new
absolute paths for each `.grproj` file. Launch the debug build of
`ghidra-rust.exe` with the indicated original fixture as its only argument.

| Fixture | Additional variables | Expected message on standard error |
| --- | --- | --- |
| [listing-edits.exe](../tests/fixtures/README.md#worker-integration) | Set `GHIDRA_RUST_CAPTURE_LISTING_PROJECT` to a new project. Add `GHIDRA_RUST_CAPTURE_LISTING_EXTERNAL` with the absolute fixture path for a separate external run. | `native listing check passed` |
| [records.dll](../tests/fixtures/README.md#debug-records) | Set `GHIDRA_RUST_CAPTURE_PDB_CHECK` to the matching PDB and `GHIDRA_RUST_CAPTURE_PROJECT` to a new project. | `native debug import check passed` |
| [decompiler-Od.dll](decompiler.md) | Set `GHIDRA_RUST_CAPTURE_DECOMPILER` to a new project. | `native decompiler check passed` |

Each check reopens the project through the desktop, waits for the worker to
exit, writes the frame without replacing an existing file and closes the
window normally. Require a successful process exit, the message and both
output files. Inspect the frame and remove the generated files after use.
Do not distribute a capture build.

## Local debugging

**Debug** opens the native Windows x64 debugger. Choose a trusted local
`.exe` or **Use open file**, then **Launch to program entry**. Arguments
go on separate lines without shell quoting. The working directory and
`NAME=value` environment overrides are optional. The loader and TLS
callbacks can run before entry. Alternatively, **Attach** pauses a local
process by PID if Windows grants access. The debugger does not elevate
privileges. WOW64 and ARM64 targets are unsupported.

**Only debug trusted programs.** A launched executable runs with your
permissions and full access to your files and network. Only the selected
process is debugged. Child processes can survive termination. The Windows
debugger uses the Windows debug API and DbgHelp and needs no GDB installation.

- Use **F5** to continue, **F6** to pause, **F11** to step one instruction,
  **F10** to step over a call, and **Shift+F11** to step out when the caller
  can be unwound. **Shift+F5** terminates a launched program or detaches
  from an attached process. End the session before quitting.
- Click the **Disassembly** gutter or press **F9** on a selected instruction.
  The red count opens **Breakpoints**. Right-click an instruction for
  **Run to cursor** and breakpoint options.
  **Breakpoints** accepts a runtime address starting with `0x` or a simple
  function name available to DbgHelp. Up to 64 software breakpoints can
  be enabled, disabled or removed. They temporarily replace a byte with
  INT3 while running. Use instruction boundaries. Avoid self-modifying code.
  **Run to cursor** uses one slot for a different instruction with no
  existing point. An intervening visible stop cancels that destination.
- The live workspace shows general registers and flags, a 256-byte memory
  page, threads and the call stack. Drag the dividers to resize panes.
  The layout menu includes **Classic** for the original docked inspector.
  Open **…** for loaded modules, the memory map, edits and output. Selecting a caller
  changes the listing. Registers and stack memory still refer to the live
  thread. **Output** shows the last 32 KiB of logpoint messages and debug
  strings sent through `OutputDebugString`, including after exit until the
  session is closed or replaced. Console I/O is unavailable.
- First- and second-chance exceptions show the exception code. Continuing
  passes an unowned exception to Windows for normal handling. An unhandled
  second-chance exception can end the process.
- **Follow RIP** links an exact stopped instruction to the open PE image
  using file identity, entry-relative addressing, executable section bounds
  and byte checks. The graph shows observed stops. Pseudocode highlights
  require an engine mapping. **Relaunch with breakpoints** uses offsets
  within the main executable and resets hit counts. DLL breakpoints and
  attached sessions cannot be relaunched.

### Breakpoint options and live inspection

Right-click an instruction for **Breakpoint options** or enter a `0x` runtime
address in **Breakpoints**. Compare a general register or `eflags` with a
hex value such as `rcx==0x29`. **Skip** ignores the first N matching hits.
**Once** removes the point on its first qualifying hit. **Log only** records
the point ID and RIP and continues. Relaunch restores eligible unconsumed
rules and starts the skip count again. Symbol names support ordinary points
only. Windows has no hardware breakpoints or data watchpoints.

**… → Memory map** shows committed regions, with limits of 8,192 rows and 32,768
queries. A partial map is marked. Click a base for memory or **Code** for
an executable region. In **Modules**, **Entry** opens the live entry point
when available. **Static** checks an entry, executable region base or
selected live instruction against the open PE. It disables Follow RIP
and requires an exact verified instruction. Browsing leaves sampled
execution counts unchanged.

Click **+** in **Watches** to add an expression. Right-click a watch to
remove it. Click a value to inspect memory at that address.
The debugger evaluates up to 16 distinct expressions of at most 96 ASCII
characters each. Use a register or number with one optional checked offset
such as `RSP + 0x20`. Numbers default to decimal. Brackets such as
`[RSP + 8]` read one little-endian eight-byte value. Unreadable results
show as unavailable. Watches do not stop the program.

**Edits** requires frame 0. Right-click a register or a writable memory row
or enter the destination directly under **… → Edits**. Enter a hex value for a general register
or `eflags` (only CF, PF, AF, ZF, SF and OF may change). For memory, use a
`0x` address and 1–32 hex byte pairs in one committed private
`PAGE_READWRITE` region. Executable, image and shared pages are excluded.

Choose **Preview** to compare values, then **Cancel** or **Apply to process**.
The debugger rechecks the stop, thread, frame, access and original value
and reads the result back. Resuming or changing inspection context clears
the preview. The session lists the last 64 verified edits. **Live edits can
crash the target or change its future behavior.** There is no undo. A partial
or unverified write may already have changed the process. Check its state
before continuing. These edits never update the executable or project.

Choose the red circle at frame 0 to keep a read-only history. Windows records
the process and thread IDs and the reported bases of the main module and
loaded DLLs. Coverage maps the main PE image relative to its entry point.
See [Recording and comparing stops](tracing.md) for capture limits,
session comparison and handling sensitive `.grtrace` files.

### Exercise the Windows debugger fixture

From an x64 MSVC developer PowerShell in the checkout, build the cooperative
fixture in a new temporary directory and run the opt-in tests serially.

```powershell
$work = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$previous = $env:GHIDRA_RUST_DEBUG_FIXTURE
try {
    $env:GHIDRA_RUST_DEBUG_FIXTURE = Join-Path $work.FullName 'fixture.exe'
    $source = (Resolve-Path tests/fixtures/windows_debug_session.c).Path
    Push-Location $work.FullName
    try {
        cl /nologo /Od /Zi $source /Fe:fixture.exe /link /DEBUG
        if ($LASTEXITCODE) { throw 'Fixture compilation failed' }
    } finally { Pop-Location }
    cargo test --locked --test windows_debugger -- --ignored --test-threads=1
    cargo test --locked --lib native_debugger_workspace_steps_at_entry -- --ignored --test-threads=1
} finally {
    $env:GHIDRA_RUST_DEBUG_FIXTURE = $previous
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
```

## Build and launch

Install Rust through rustup and Visual Studio Build Tools with **Desktop
development with C++**, the x64 MSVC toolchain, a Windows SDK, and **C++ Clang
tools for Windows** (`Microsoft.VisualStudio.Component.VC.Llvm.Clang`). The
build script needs its clang and lld-link for the DWARF PE fixtures. Open a new
PowerShell window and run these commands in a native checkout.
[Rust setup for Windows](https://learn.microsoft.com/en-us/windows/dev-environment/rust/setup)

```powershell
rustup toolchain install 1.98.1-x86_64-pc-windows-msvc --component rustfmt,clippy
cargo +1.98.1-x86_64-pc-windows-msvc build --release --locked --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\ghidra-rust.exe
```

The app icon is built into both EXEs, so Explorer, Start, and pinned taskbar
entries show it.

The menu bar contains window controls. Drag an empty part to move the window
or double-click it to maximize or restore. Drag the edges to resize.

Each worker is created inside its own kill-on-close Job Object, so the job
applies before the worker runs. The job limits it to one process and 2 GiB
of process memory. Before accepting requests the worker verifies the job's
limits, including kill-on-close and no breakaway. Launching a worker directly
from a shell or an unrelated job can therefore fail. Use the desktop or
headless controller. The worker inherits only its protocol and diagnostic pipes
and has no console. It receives a reduced environment with Windows, profile
and temporary paths and the image and result limits. A watchdog limits CPU
time per request and ends the worker with exit code 124, which the app
reports as the CPU time limit.

**Use trusted binaries, projects and debugger traces.** On Windows x64 each
analysis worker, including an optional debug peer, runs in a fresh
least-privileged AppContainer without network capabilities. The controller
checks the suspended child's identity, restrictions and job before resuming
it. It passes read-only handles to the retained image and selected companion.
The worker uses embedded language definitions. An unrestricted worker
launch is refused. Direct in-process Rust analysis, the live debugger and
other Windows architectures do not have this boundary.

When opening a project or a recovery copy, the x64 desktop and headless
controller run SQLite in a separate AppContainer on a bounded snapshot.
The host accepts a fixed set of records, checks the project version, decodes
the returned data and verifies the embedded image hash. It still requires
explicit selection of external images. Allow temporary space for snapshot
copies, returned records and any extracted image. Saving and verification
of newly written project and trace databases still run in the host.

An index open, search or function lookup uses a disposable reader for the
whole operation. The host verifies page and record checksums before sending
bounded data over pipes. The reader checks the page directory and inflates
and parses requested records without opening index paths. The host repeats
JSON and program checks on replies. Index file management, result validation
and the temporary reference lookup stay in the host.

For [trace Open and Compare](tracing.md#format-and-limits), the x64 desktop
starts a separate least-privileged AppContainer with no network capabilities.
It grants the temporary identity read access to a snapshot and read/execute
access to a private copy of the worker.

Each isolated launch copies and verifies the worker executable. Allow
additional disk space and startup time, especially for a second worker.
Setup needs a local temporary
directory without reparse points and permission to register a disposable
profile and run the private executable. If setup fails, the operation stops.
The app removes the profile and staging files after normal completion.
Normal host shutdown allows up to ten seconds for pending isolated cleanup
after the UI closes. Forced termination, cleanup failures or a timeout can
leave a temporary profile and files behind. This does not establish safety
for hostile inputs.

### Debug info on Windows

Windows runs optional DWARF and PDB prototype renders in a separate,
single-use sibling worker with its own Job Object. The sibling opens its
own copy of the binary and any companion, so it can briefly add a second
snapshot of each to memory use. Starting it, opening the image and replaying
names, types and signatures count against a setup budget. The budget is
two seconds for the first sibling of an image, then adapts between one and
five seconds. The render gets its own budget once the sibling is ready. On a
cold or busy system, the function can keep its inferred prototype with
`Debug setup timed out`. A later Refresh gets at least the same budget. Use
the `performance` host trace to measure the phases. Linux timings say nothing
about Windows latency. [Debug information](analysis.md#debug-information)

If Windows cannot confirm that an optional debug peer has exited, that
analysis session stops launching peers. Later requests for optional debug
work keep the inferred rendering with a shutdown warning. Save your work
and restart. Closing the program reports the failed cleanup.

## Reproduce the Windows checks and portable ZIP

Install Python 3.11+ on PATH as `python` to collect dependency notices during
packaging. Run this from the repository root.

```powershell
rustup run 1.98.1-x86_64-pc-windows-msvc powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

The script builds the PE fixture and the clang DWARF PE fixtures, runs checks
including worker integration, and packages the EXE, ZIP, and checksums in
`target\dist`, or `CARGO_TARGET_DIR\dist`. Tests use `--features test-hooks`
in debug and release, and the DWARF tests check the fixture's named
declarations in both. Release tests also run the desktop executable in worker
mode to exercise its inherited pipes. The packaged executables are built
without the feature. GitHub Actions runs the script with `-SkipTests`.
The local release checks also use the optimized worker for the generated
[RV32 and RV64 ELF cases](../tests/fixtures/README.md#risc-v-compressed-instructions).
The separate compiler-generated RISC-V checks are opt-in.

The [debug record fixtures](../tests/fixtures/README.md#debug-records)
exercise a local MSVC PDB, a PE DLL with DWARF, Clang/LLD x86 and ARM64
PE/PDB pairs, and cross-linked ELF and Mach-O images. Clang compiles
freestanding C++ declarations. The Rust toolchain's `rust-lld.exe` links
the non-Windows images. The native x64 worker reads the files without
executing them. A separate MSVC syntax check compares register contexts,
debug events, memory records and PE layouts with the installed x64 SDK.
Use **Analysis → Load PDB…** with the matching DLL and PDB to
[review the types](analysis.md#local-pdb-files) in the desktop.

The script also supplies Clang and LLD to the
[function prototype tests](../tests/fixtures/README.md#function-prototypes).
They inspect target-specific object storage and analyze linked PE callers
on x86, x64 and ARM64. The test workers never execute these input images.

To check the packaging gate natively, pass release pairs built with and
without the feature:

```powershell
.\scripts\test-package-windows.ps1 -HookedRelease <dir> -CleanRelease <dir>
```
[Release workflow](releases.md)

## Native updater process checks

The build script sets `GHIDRA_RUST_TEST_UPDATER_DRIVER` for the native
updater tests. These exercise process replacement, project handoff,
cancellation, and cleanup, including with the release GUI subsystem.

```powershell
cargo build --locked --target x86_64-pc-windows-msvc --example updater-test-driver
$env:GHIDRA_RUST_TEST_UPDATER_DRIVER = (Resolve-Path target/x86_64-pc-windows-msvc/debug/examples/updater-test-driver.exe).Path
cargo test --locked --target x86_64-pc-windows-msvc --test windows_updater
```

If you set `CARGO_TARGET_DIR`, resolve the driver under that directory.

## Desktop check

Open `target\windows-fixture\sample.exe` in the release desktop. Check
Listing, Graph, and Decompiler selection, then follow a call and go Back.
Rename and undo, add a comment, and reopen an embedded and an external
project. Verify saved provenance, unchanged fixture bytes, and worker
shutdown. [Fixture checklist](../tests/fixtures/README.md)

Create a typedef for `uint32_t` in the Data Type Manager. Select a verified
four-byte variable in `branch_loop`, press **T** and assign the typedef.
Confirm the declaration changes and the instruction selection still follows
uses of that variable. In the Program Listing, apply a two-field structure to
eight bytes of mapped data. Expand it, check the field offsets, then save
and reopen the project. Clear one assignment and use **Undo** in the manager
to restore it. [Applying types](analysis.md#apply-a-type)

Then open `target\windows-fixture\sample-dwarf.exe`. Check that inferred
code is usable while optional work runs and that the debug declaration
replaces it in place. Click an instruction or call during the wait and check
that selection still follows its exact mapping. Save during an optional
render and reopen to see the saved inferred view, then Refresh and save the
debug view. Navigate or close during a render and check that the next
function still works.

## Troubleshooting

- If OpenGL startup fails, try a local desktop session with a working driver.
- If `cl.exe`, `link.exe`, or SDK libraries are missing, check the C++ workload
  and try an **x64 Native Tools Command Prompt for Visual Studio**.
- If the build script reports missing clang or lld-link, add **C++ Clang
  tools for Windows** to the Build Tools installation.
- If a parent job or endpoint policy blocks creating the worker inside its
  job, the app reports the startup failure and stops analysis.
- If a PE is flagged as a conventional UPX stub, the app can still show
  listing, graph, strings, and bytes. [Packed-image coverage](analysis.md#confirmed-calls-and-functions)
