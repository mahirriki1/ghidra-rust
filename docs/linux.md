# Linux x64

## Run a download

Extract `ghidra-rust-VERSION-linux-x64.tar.gz` and run `./ghidra-rust` from
the extracted directory. If you downloaded the standalone executable, give
it execute permission with `chmod +x` first. [GitHub Releases](https://github.com/mahirriki1/ghidra-rust/releases)

You need a glibc-based x86-64 system, an X11 or Wayland desktop with OpenGL,
and bubblewrap (`bwrap`) with working unprivileged user namespaces. Keep the
archive's licenses and notices when redistributing the app.

## Local debugging

The experimental **Debug** tool supports a single local x86-64 Linux
process using GDB/MI 3. Install GDB at `/usr/bin/gdb` to use it. Static
analysis works without GDB. The debugger was tested with GDB 18.1.

**Only launch trusted executables.** The target runs with your permissions,
outside the analysis worker’s bubblewrap sandbox. It can access your files,
environment and network. GDB starts with initialization files, automatic
script loading, debuginfod and shell startup disabled. These settings do
not isolate a target. Use a disposable VM for unfamiliar programs.

1. Choose **Debug** in the menu row. No static image needs to be open.
2. For **Launch**, enter the absolute executable path or choose **Use open file**
   for a file opened directly from disk. Put each argument on
   its own line without shell quoting. Optionally enter an absolute working
   directory and environment overrides, one `NAME=value` per line. Blank
   directory and environment fields use the debugger's defaults.
3. Choose **Launch to program entry**. GDB stops at the relocated ELF entry,
   which usually precedes `main`. The dynamic loader may run before this stop.
   A signal or early exit can interrupt startup.
4. Alternatively, select **Attach**, enter the PID of a process you control
   and choose **Attach and pause**. Linux tracing permissions can deny this
   even for a process owned by your user. The debugger does not elevate
   privileges or change host tracing policy.

| Key | Action during a session |
| --- | --- |
| `F5` | Continue |
| `F6` | Pause |
| `F9` | Toggle a breakpoint on the selected disassembly instruction |
| `F11` | Step one machine instruction |
| `F10` | Step over an instruction, including a call |
| `Shift+F11` | Run to the current frame’s return when GDB can unwind it |
| `Shift+F5` | Terminate a launched target or detach from an attached one |

Session controls sit on the main toolbar. Hover over an icon for its action
and shortcut. Drag dividers to resize panes. The layout menu at the right
offers **Focus code**, **Classic** and **Hide inspector**. Open the red count
to manage breakpoints. While paused, select **… → Output** to see logpoints
and any captured terminal output. The
last 32 KiB remain available after exit until you close or replace the
session. Narrow windows put the decompiler in a tab beside disassembly.

End the session explicitly before quitting. On normal desktop shutdown GDB is asked to quit,
which terminates a launched process or detaches from an attached one.

### Inspect a stopped process

For a first run, launch an executable with symbols. Open **Breakpoints**, enter
`main`, choose **Add breakpoint** and continue with `F5`. When it stops, open
**Call stack** and select a frame to see its code.

- **Disassembly** shows instructions decoded by GDB at runtime addresses.
  Click the gutter or select an instruction and press `F9` to add or remove
  a software breakpoint. **… → Go to RIP** returns to the live instruction.
  Right-click another instruction for **Run to cursor**. The
  temporary destination expires at the next visible stop, including an
  interruption. Choose an address without an existing breakpoint.
- **Breakpoints** accepts a runtime address prefixed with `0x` or a simple
  function name such as `main`. An unresolved name stays pending. Enable,
  disable or remove a breakpoint, inspect its hit count, or click a resolved
  address to open the live listing or watched memory. The 64-point limit
  includes disabled points, watchpoints and the run-to-cursor destination.
- **Registers** shows general and segment registers, flags, x87, XMM0–15 and
  MXCSR when available. Click a register to inspect memory or right-click
  to open its address in disassembly. The filter icon shows changed registers
  only. Earlier values appear inline when space allows and on hover for consecutive observed
  stops on the same thread and frame.
- **Memory** shows 256 bytes per page in hex and ASCII. **Follow stack**
  tracks the selected frame’s stack pointer. Type a hex address and press
  Enter to pin a page across stops. Unavailable bytes appear as `??`.
  Color highlights changed registers and bytes compared with the preceding stop
  when the thread and frame level match.
- **Threads** selects a thread and refreshes its stack and registers.
  **Call stack** selects a frame for inspection. The inspector shows the
  selected thread and frame. Execution controls act on that thread’s innermost
  frame. GDB may be unable to recover some caller registers.

The debugger displays
up to 128 threads and 64 frames. A GDB result over 64 KiB can make a view
unavailable. The debugger reports signals and exit status and retains the
last 32 KiB of combined terminal output from launched
programs. There is no interactive stdin or output capture for attached
processes.
Launch settings and process state are independent of open projects and are
never persisted in them.

### Breakpoint options

Right-click an instruction and choose **Breakpoint options** to copy its
address, or enter a runtime address beginning with `0x` in **Breakpoints**.
Symbol names support ordinary software breakpoints only.

- For **Software** or **Hardware** execution points, optionally compare one
  general register or `eflags` with a hexadecimal value, such as `rax==0x10`.
  **Skip** ignores the first N matching hits. **Once** removes the point
  after the first qualifying hit. **Log only** writes the point ID and RIP
  to Output and continues. Logging can slow down frequently executed code.
- **Write**, **Read** and **Access** watch one byte at the supplied address.
  Write watchpoints detect changes. A store of the same value may be missed.
  Watchpoints and hardware execution points depend on GDB and CPU support.
  Hardware slots are limited and an error may appear only when you continue.
- **Relaunch with breakpoints** is unavailable while advanced rules remain,
  even when disabled. Remove them or let one-shot rules expire and reach
  another visible stop to restore eligibility.

### Map, watches and live edits

**… → Memory map** shows up to 8,192 regions from at most 2 MiB of the process memory
map. A partial map is marked. Click a base to inspect memory or **Code** to
disassemble an executable region. **Static** checks the map base or selected
live instruction against the open image. It turns off Follow RIP and uses
the same identity, byte and exact-instruction checks described below.
Browsing does not add an observed stop or increment block counts.

Click **+** in **Watches** to add an expression. Right-click a watch to
remove it. Click a value to inspect memory at that address.
The debugger accepts 16 distinct expressions of up to 96 ASCII characters
each. Use a register or number with one optional checked offset. Numbers
are decimal unless prefixed with `0x`. For example, `RSP + 0x20` gives an
address and `[RSP + 0x20]` reads eight bytes there in little-endian order.
Unavailable values stay explicit. Watches do not run arbitrary GDB commands
or stop execution when values change.

**Edits** changes the live process only. Select frame 0, then right-click
a register or writable memory row, or enter a destination under **… → Edits**.
Use a hexadecimal value for a general register or `eflags`. Only CF, PF, AF,
ZF, SF and OF may change. For memory, enter a `0x` address and 1–32 hex byte
pairs within one private, writable, non-executable region (`rw-p`).

Choose **Preview** and check the stop, thread, destination and both values.
**Cancel** discards the preview. **Apply to process** rechecks the stopped
context and old value, then verifies the result. Execution and inspection
changes invalidate the preview. The last 64 verified edits are shown in
the session. **A write can crash the target or change its future behavior.**
There is no undo. A failed verification or partial write can leave changes
in the process. Inspect the live value again before continuing. The debugger
does not write these edits to the executable or project.

### Follow execution in the static views

Open the **same ELF file** for static analysis, then launch it in **Debug**
or attach to a process that has mapped it. Leave **Follow RIP** enabled
and select frame 0. A verified stop selects the exact instruction in the
listing and highlights its expression in the decompiler when the engine
provides a mapping. Switch to the graph with `Space` to see the current
block outlined in orange. Turn off **Follow RIP** to keep the static
selection fixed while stepping.

The debugger reads the stopped process’s executable mappings at each stop
and uses file offsets to account for PIE and ASLR. It checks the device and
inode against the retained analyzed file, verifies its snapshot on first
use and after metadata changes, and compares the stopped instruction bytes.
A separately copied executable, including an embedded project extraction,
has a different identity. Open the actual mapped file for synchronization.
The same checks apply when the open image is a shared library. Unmapped
addresses, ambiguous offsets, modified instructions and instructions without
a known function or an exact graph row stay in the live listing. The debugger
does not import runtime code into the static image.

**Recent stops** lists up to 16 verified stops. Graph counters record stops
in up to 4,096 blocks for the current session and image. They do not count
instructions executed between stops or imply a complete trace.

Choose the red circle at frame 0 to keep a longer history. Linux records the
process ID and GDB thread number, which may differ from the kernel thread
ID. Its module list shows file-backed executable mappings with their start
addresses. Coverage verifies stops in the main ELF image using file offsets.
See [Recording and comparing stops](tracing.md) for capture limits,
the read-only timeline and offline `.grtrace` files.

After a launched program ends, **Relaunch with breakpoints** starts it with
the previous settings and resets hit counts. It resolves symbols again and
translates executable breakpoints through unique file offsets. Relaunch is
unavailable for attached sessions or when an address breakpoint cannot be
bound to the main executable. Changes to the executable’s identity, size or
change timestamp require returning to setup. No live settings are saved to
disk.

To exercise the opt-in live tests with GCC, GDB and local tracing permission,
run `cargo test --locked --test linux_debugger -- --ignored`. The tests launch
local fixtures and attach only to a cooperating child of the test harness.

## Menu entry and icon

Each time the desktop starts, it adds itself to your application menu, so
KDE Plasma and other Wayland desktops can show its icon. It writes two files
in your own data folder (`$XDG_DATA_HOME`, usually `~/.local/share`):

- `applications/io.github.mahirriki1.GhidraRust.desktop`
- `icons/hicolor/256x256/apps/io.github.mahirriki1.GhidraRust.png`

The menu entry starts the executable you last ran. The app rewrites a file
only when its content is out of date, for example after you move the app.
It never needs root, skips folders that are symlinks, and keeps running if
it cannot write. It creates a missing data folder only inside a folder you
own. The headless tool, analysis workers, and builds started with
`cargo run` write nothing.

The app only updates an entry it wrote itself and that nobody has changed
since. If you edit the entry, for example with a menu editor, or replace it
with an empty file, the app leaves it and the icon alone from then on. To
remove the entry, delete both files; they come back the next time you
start the desktop unless you leave an empty entry file in their place.

If a system package already installs the entry under `/usr/share`, the app
writes nothing and removes the two files it wrote earlier, so your menu uses
the packaged entry. An entry you edited stays.

The archive's `share/` folder has the same two files for packagers. Its
entry runs `ghidra-rust` from `PATH`.

## Runtime compatibility

Release packages are built on Ubuntu 24.04. Check `BUILD-INFO.json` in the
archive for the measured glibc requirement and direct shared libraries.
Graphics and desktop libraries may also load at runtime. Run
`ldd ./ghidra-rust` on a trusted build to diagnose missing direct libraries.

On Ubuntu 24.04 with AppArmor restrictions, an administrator can load the
distribution's scoped bubblewrap profile. This leaves the system-wide
user-namespace restriction enabled.

```sh
sudo apt-get install --no-install-recommends apparmor apparmor-profiles
if [ ! -e /etc/apparmor.d/bwrap-userns-restrict ]; then
  sudo install -m 0644 \
    /usr/share/apparmor/extra-profiles/bwrap-userns-restrict \
    /etc/apparmor.d/bwrap-userns-restrict
fi
sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
```

See the distribution's documentation for other user-namespace policies.
[Ubuntu AppArmor guidance](https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007) ·
[Ubuntu profile packaging](https://lists.ubuntu.com/archives/noble-changes/2024-September/041745.html)

## Build and desktop check

Install the native build dependencies and run `scripts/build-linux.sh`.
The script checks the worker and builds the portable archive. Open the C
fixture in the running desktop to check navigation, selection syncing, and
project save/reopen. [Build steps](releases.md#repeatable-local-builds) ·
[Fixture checklist](../tests/fixtures/README.md)

## Worker isolation

Bubblewrap gives the worker private namespaces, no network, and read-only
access to the executable, selected input, and required system libraries.
It requires a conventional `/usr`-based layout. Nix-style layouts are outside
package coverage. If containment or file identity setup fails, analysis stops.

Each worker has a 2 GiB address-space limit and an approximately 20-second
per-request CPU budget. SQLite project parsing runs in the desktop process.
[Project trust boundaries](analysis.md#resource-limits-and-trust-boundaries)

## Troubleshooting

If Wayland/Mesa cannot initialize OpenGL, try X11 software rendering. Use the
downloaded executable in place of the Cargo command if running a package.

```sh
env -u WAYLAND_DISPLAY LIBGL_ALWAYS_SOFTWARE=1 cargo run --release --locked
```
