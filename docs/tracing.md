# Recording and comparing stops

On Linux and Windows x64, **Debug** can record a sequence of pauses in a
trusted local program. The timeline shows the state captured at each stop.
The process stays at its actual stop while you browse. You cannot rewind it
or restore a snapshot into a process.

**Use trusted targets and keep recordings private.** A launch runs with your
permissions. Register values, instruction bytes, memory, symbol names and
module paths can expose private data. Compression does not encrypt a trace.
See [Resource limits and trust boundaries](analysis.md#resource-limits-and-trust-boundaries).

For a separate, opt-in experiment with a fixed arithmetic loop, see
[developer fixture replay](fixture-replay.md). It accepts only a complete
sequence of the fixture's arithmetic steps. Ordinary timelines retain the
limitations described here.

## Record a session

1. [Launch or attach on Linux](linux.md#local-debugging) or
   [Windows](windows.md#local-debugging). Pause and select frame 0. Finish
   or cancel any pending edit preview.
2. Choose the red circle on the bottom bar (**Record paused stops…**).
   The default is 512 stops with no additional memory
   ranges. **+ Stack** follows the selected thread's stack pointer at each
   stop. **+ Address** reads the same hexadecimal address each time.
   Select up to four ranges of 1–256 bytes each.
3. Choose **Start recording** to include the current pause. Step with
   `F11` or continue to another stop. A visible pause adds one observation.
   Browsing the live listing, changing frames and refreshing the inspector
   do not add stops. Auto-continued logpoints and internal breakpoint
   maintenance are omitted.
4. While paused, click a marker on the bottom bar to inspect that stop
   or choose the clock (**Timeline**) to review the recording. Hover over
   the bar for stop details. The arrows move between recorded stops.
   Choose the circled square (**End recording**) to finish capture
   without resuming. The timeline opens even when the live
   inspector is collapsed. Returning to live debugging restores the inspector
   layout and normal **Follow RIP** behavior. You can still browse after exit.

One recording is available per debug session. Recording ends when you
stop it, the session ends, the executable identity is lost, a capture
fails or a limit is reached. Earlier accepted stops remain available.
Relaunching starts a new session with recording off.

## Inspect changes

The left column lists the sequence number, elapsed time and live instruction
pointer. Select a row, use the arrow buttons or enter a stop number. Hover a
row for the thread, reason and full address. **Stop** shows the launch or
attach mode, process and thread IDs, debugger stop number, time since
recording began, instruction bytes when available and the image SHA-256.
Linux reports the GDB thread number. Windows reports the native thread ID.

**Previous** compares with the preceding recorded stop, even if it belongs
to a different thread. **Pin stop** holds a baseline while you select other
stops. Use **Compare file…** to load another recording of the same binary
and **Other session** to choose its baseline stop. The image format, size
and SHA-256 must agree. Matching stop numbers in different runs need not
represent the same event.

- **Registers** puts changed values first. **Stack** compares frames by level.
- **Memory** compares matching fixed ranges or equal-length stack ranges
  by offset from each captured stack pointer. A failed or short read is
  unavailable. It is never filled with zeroes.
- **Modules** compares executable mapping starts on Linux and module bases
  on Windows. Addresses can differ between runs because of relocation.

## Check coverage

Open the matching executable for static analysis. In the timeline, choose
**Coverage → Verify coverage**, or **Verify both** for two compatible traces.
A separate worker analyzes the open binary. Verification checks the binary
identity and hash, the main-image mapping, file-backed executable bytes
and exact instruction boundaries in fresh function graphs. It does not
execute the program. A saved project graph cannot supply this evidence.
For an edited listing, the worker first replays the committed definitions.
Changing a function body or another listing definition clears verified counts
and static jumps. Verify again to match both recordings to the new boundaries.

| View | What is counted |
| --- | --- |
| Instructions | Stops at each matched static instruction |
| Blocks | Matched stops within each function and basic block |
| Functions | Matched stops in the function, including repeated stops in one call |
| Branches | Observed single-instruction steps along a known graph edge, including fall-through |

For example, two pauses in one block contribute two block samples.
Continuing from a breakpoint to another breakpoint contributes no branch
evidence. An edge needs consecutive stops, the same thread and load bias,
an uninterrupted instruction step, and a verified source and destination.
A change to the stopped context can break that chain.

Click a count row to select a matching stop and navigate to its static
instruction. Click again to cycle through matching stops. Baseline-only
rows have no corresponding stop in the current recording. **Static** on the
stop summary opens the selected match. In the function graph, **recorded**
counts show the current verified recording while browsing history. Saved
graphs need recomputation before those counts appear.

Only sampled stops are counted. Missing or altered bytes, other modules,
ambiguous mappings or graph ownership, and unavailable instructions can
leave stops unmatched. Verification considers at most 128 candidate functions
across both runs. **Partial graphs** flags omissions or analysis warnings.
The results cannot establish total instruction executions or function calls.

## Export and reopen

Choose the timeline's save icon (**Export…**) and a new filename. Export saves the current recording
through the last captured stop, including all selected memory. It leaves
any previous file intact. **Compress** enables zlib and is on by default.
Coverage is recomputed on demand. The executable, live controls, launch
settings, comparisons and static project are separate from the trace.

With no debug session open, use **Debug → Open trace…** to browse a
`.grtrace` file offline. Opening a trace does not launch a target, attach
to a process or open any recorded path. **Last timeline** reopens the
in-memory view. **Swap sessions** exchanges the two retained histories.
Each program tab has its own debugger and timeline. Closing a program or
quitting with an unexported recording prompts you to cancel or discard it.
Cancel, then export from the timeline to keep it. Use **Swap sessions** to
check the other retained recording. A new stop after export makes the
recording unsaved again. A project save does not export either recording.

Export before opening more traces or starting more sessions. Replacing a
retained history can evict the older recording. **Forget traces…**
discards the in-memory histories without deleting files on disk.

### Format and limits

Version 1 uses a separate SQLite database with a bounded header and
sequenced stop records. The start time is Unix milliseconds. Stop times
are monotonic microseconds from the start of recording. Stop records use
prefix and suffix deltas with a full checkpoint every 64 stops.

- Up to 4,096 stops per recording, 256 KiB of serialized data per stop and
  32 MiB of expanded stop records in total. The database may be at most
  64 MiB. Runtime memory also includes decoded structures and worker data.
- Up to 128 register entries, 64 stack frames and 256 module rows per stop.
  Available registers, stack unwinding and module information depend on
  the debugger and target. Text fields are bounded to 512 UTF-8 bytes.
- The reader checks a private copy, the exact schema, record sizes and a
  checksum. On Windows x64, **Open** and **Compare** read the database
  and decompress records in a disposable AppContainer. The desktop
  validates the returned stops before displaying them. Linux and the
  low-level Rust `store::load` function parse in process. Windows x64 hosts
  can call `store::load_with_executable` with a trusted worker executable.
  A valid checksum
  can detect accidental changes and provides no proof of who made the
  file or what actually ran. Treat file histories as untrusted even after
  matching their recorded bytes to an executable.
