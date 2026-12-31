# Large projects and persistent analysis

Save a project with **Ctrl+S**. Open **Analysis → Project index…** and
choose **Disassembly** or **Disassembly and pseudocode**. Choose
**Build / Resume**. The second mode can take considerably longer.
Keep using the active program while indexing runs. **Cancel** in this
window stops the index job. **Analysis → Cancel analysis** also stops
foreground analysis when it is running. Switching programs cancels the
job. The window can be closed and reopened while the job continues.
During a build, the address identifies the current function. Completed
counts advance only as whole batches are published. Startup also checks
for cancellation while copying a large project, extracting its embedded
image and rechecking the retained input.

The pass covers the function inventory saved in the project. To expand
that inventory, run **Analysis → Discover functions** first and save
again. Indexing can record a call to a new target without adding it to
your function list. A completed pass means each saved entry was attempted.
Look for missing graphs, limited walks, a truncated inventory, incomplete
references and the count of functions with pseudocode. The walk limits
and individual decompiler failures still apply.

## Reopening and resuming

For a project named `demo.grproj`, the optional directory is
`demo.grproj.grindex` in the same folder. Keep the two together to reuse
the index. The project alone still contains the annotations, types,
manual definitions, inventory and portable analysis snapshot. An external
project still requires explicit selection of the correct binary.

1. Reopen the project, select the original mode and choose **Open saved
   index**. This also works with an incomplete pass. Loading rebuilds a
   temporary reference lookup from the saved evidence. Graphs and
   pseudocode stay on disk until needed.
2. Choose **Build / Resume** to verify the saved prefix and continue from
   the first missing batch. The two modes have independent progress.
   A partially written temporary file never advances progress. One writer
   reserves the directory at a time, across both modes. Other sessions
   can open the pages that were already published. If a worker stops
   while processing a batch, the controller can retry a shorter prefix.
   The worker restart limit still applies. If a single entry repeatedly
   stops discovery, the pass reports that address and retains prior pages.
3. Navigate normally. After a memory-cache miss the desktop can read a
   single saved function in the background. A missing or invalid entry
   falls back to the ordinary worker path. Saved graphs and code keep the
   **Saved analysis** provenance. **Refresh function** requests a live
   computation. Refresh does not rewrite the index.
4. Use **Detach** to stop using the on-disk results. Displayed and recently
   used functions may still be present in the ordinary memory cache.

Edits can detach an index or cancel an active job. Save the changes and
open or resume the matching pass. The index key includes binary identity,
architecture and section mappings, analysis and discovery versions,
inventory, effective names, local overrides, signatures, type replay,
listing definitions, debug state and mode. Comment-only edits do not
require regenerating the analysis. An index is optional saved evidence.
It cannot mark live discovery complete, replay edits or populate the
live discovery queue.

To reclaim space or rebuild a damaged index, close the project and move
the entire corresponding `.grindex` directory aside. Build again at the
original location. The app never deletes unknown files, old contexts or
individual parts of a damaged index. An interrupted write may leave a
temporary file that counts toward disk usage. Keep saved pages private.
They can contain names, instructions and recovered text from the input.

## Finding code and references

In **Text search**, enter a literal of up to 256 UTF-8 bytes and choose a
source. Disassembly-only indexes search instructions. Case folding
affects ASCII letters only. Disassembly matches the mnemonic and
operands separated by one space. Pseudocode matches a single
rendered line. There is one hit per matching line per function. A query
can return up to 10,000 lines within a 4 MiB result allowance. The window
reports truncation. A compact trigram filter skips unlikely functions.
Candidates are decoded and validated individually before matching.
Short queries can require reading every function.

Double-click a hit to open its owner. An instruction hit selects its
exact address. A pseudocode hit selects an instruction only if a single
engine mapping covers the whole match and contains exactly one address.
Other hits open the owning function. The ordinary **Ctrl+F** search still
covers loaded program text independently of the index.

In **References**, choose an exact target with **To address**, or an
owning function entry with **From function**. Enter a hexadecimal
address, or select **Use current**, then **Find**. **Next page** uses
the previous row as its cursor. Each page holds up to 256 references.
Double-click a row to visit the source instruction. Direct calls,
reads, writes and address formation remain separate. A propagated
pointer is marked explicitly. Forming an address does not establish a
memory access. These lists include only evidence in committed pages.

## Resource budgets

Optional environment variables are read at process startup or first use.
Use whole MiB. Numeric values are clamped to the listed range. Missing or
unparseable values use the default. Restart the desktop after changing them.

| Variable | Default | Range | Applies to |
| --- | ---: | ---: | --- |
| `GHIDRA_RUST_IMAGE_MIB` | 256 | 1–256 | Input image admission, including embedded images |
| `GHIDRA_RUST_RESULTS_MIB` | 64 | 8–256 | Accounted session result allocations per open program |
| `GHIDRA_RUST_INDEX_MIB` | 512 | 16–4,096 | Stored pages per project directory, including previous contexts |

The 2 GiB worker envelope reserves three full image sizes at peak,
128 MiB for a possible companion and 1,152 MiB for non-image use.
The host checks the retained file length before starting analysis.
The worker checks it again and reserves space for the input plus one
byte to detect length changes. If the reservation fails, loading stops. The image remains immutable.
The engine and scanner can retain separate copies. Admission does not
guarantee that a complex binary will fit. The process memory limit and
per-request CPU and wall deadlines remain in force.

The memory cache evicts least recently used unpinned results. Program
listing storage and each worker's separate render cache have individual
limits of one eighth of the configured result budget, capped at 8 MiB.
Each worker keeps up to 64 final renders with at most 2 MiB per render.
Preparing additional portable results uses up to half the session budget.
Lazy loading reserves space for layout and highlighting before preparing
either. The independent indexing session
limits its own result store to 8 MiB. It passes one graph and its render
directly to the page writer, skipping layout and syntax highlighting.
The desktop, open programs, active workers, displayed results, I/O
buffers, page metadata and temporary analysis jobs all contribute to
process memory. The result budget covers only the specified caches.

The temporary reference database has a 2 MiB page-cache setting and a
file ceiling of the smaller of 512 MiB and the index budget. It uses
a private SQLite temporary file created by the application and two
orders of the same evidence. A fresh attachment rebuilds this database.
Its temporary storage and SQLite journals are additional disk costs.

## Bounds and failure behavior

| Resource | Bound and behavior |
| --- | --- |
| Input and project | 256 MiB image ceiling, 352 MiB project ceiling, 128 MiB debug companion, 8 MiB JSON annotations |
| Inventory | 262,144 functions and 8 MiB escaped names in current worker inventories |
| Portable result snapshot | Displayed function plus up to 128 recent functions within 16 MiB of additional serialized results |
| Project metadata and discovery | Shared 48 MiB encoded allowance, with separate JSON node checks |
| Single graph | 2,048 instruction attempts, 128 displayed blocks, 4,096 edges, 2,048 calls |
| Pseudocode | 2 MiB per function, 32,768 mappings and 131,072 instruction links |
| Worker discovery | Up to 128 seeds and 16,384 decode attempts per batch |
| Live references | Up to 16,384 entries per evidence class in a reply and the live aggregate. The disk index stores separately validated batches. |
| Saved pages | Up to 32 owners per page, 16 MiB per encoded or decoded record, 64 MiB per page, 65,536 directory entries. Declared expanded bytes are limited to 16 times the disk budget. |
| Manual signatures | 1,024 overrides, 32 parameters each, 4,096 parameters total and 480 KiB encoded |
| Listing definitions | 32,768 instructions and 4,096 ranges per category within 480 KiB. Each edit or body still fits 2,048 instructions, with up to 128 body ranges. |
| Reference refresh after listing edits | Batches of affected known owners until complete, cancelled or bounded by worker/session limits. Live evidence can still be partial. |

These limits preserve the existing project and annotation formats.
Older versions of the application may reject projects or sidecars that
exceed their smaller limits. The DWARF scan retains its separate 128 MiB
encoding budget even for larger executables.

Large listing and signature replacements travel in bounded frames. The
worker accepts a single request only after checking its complete length,
request ID, offsets and digest. A partial replacement cannot install
a prefix. Ordinary requests retain the existing single-line transport.

## Saving and recovery

Opening a project records its file identity, length, modification time
and a digest of the exact bytes copied for validation. The first manual
save checks all four values and stops on a mismatch. The first save builds
a new database from validated records.

Repeated manual saves by the same writer can reuse unchanged records in
a private copy of the last successful snapshot. The writer checks the
copy against a digest retained in this session before using it as a
writable database. A different file at the checkpoint path stops the
save even if its contents are identical. A renamed checkpoint or a hard
link to it still receives the conflict checks. Use Save As with a separate
file to preserve both versions. Changing the destination file or embedding
mode starts a complete snapshot. The input is independently verified even
when reusing an embedded image.

Every save still stages a complete file, checks the schema and record
sizes, syncs the file, repeats the protected-destination checks and
publishes atomically. Allow space for the complete new project and
temporary SQLite work. An interrupted save leaves the last published
snapshot available. Logical record reuse still involves copying and
hashing the database. Unsaved edits are outside this checkpoint.
An abrupt exit can leave a private staging folder named `.grproj-…`
beside the destination. It can contain embedded bytes or annotations.
The application never promotes its contents during recovery. Reopen
the published project to recover the last completed save.

Index pages use a separate publication path. Each batch has a checked
directory, a digest for each compressed record and a binding to its
exact consecutive inventory entries. The writer syncs an unpublished
file and publishes it without replacing another page. A batch that
exceeds the remaining page or directory budget can be retried with
fewer owners. When even one owner cannot fit in the remaining disk
budget, the pass stops. If an individual record exceeds the 16 MiB
record limit, the index keeps its graph alone when possible. Missing
graphs and pseudocode are counted in coverage. Resume verifies the
compressed bytes of every prior batch before skipping any owners.
Normal reads validate each requested record again, including instruction
spans, manual bytes, UTF-8 boundaries and semantic mappings. Checksums
detect damage. They cannot authenticate saved analysis or guarantee that
a search filter from an untrusted source is complete.

Use trusted projects and inputs. Project parsing runs in the host.
Windows jobs and watchdogs limit resource use while leaving filesystem
and network access available. Linux analysis retains its bubblewrap
requirements. See [resource limits and trust boundaries](analysis.md#resource-limits-and-trust-boundaries).

## Rust host API

Call `Analyzer::index_project` on a background thread with a host-selected
project path, explicit external image when required, trusted worker
executable, options, mode and progress callback. Cancel with the token
in the options. Use a fresh token for a later run. An existing analyzer
can call `read_index` for its current context. A `ProjectIndex` offers
`progress`, `load`, `search` and `references`. A host can retain a
`ProjectWriter` to request repeated guarded checkpoints and inspect
`SaveStats`. Use `ProjectWriter::load` to start with a guard on the
opened path. These are Rust APIs. The [console protocol](headless.md)
accepts no new paths or commands.

## Measuring a pass on Windows

The optional Windows probes generate a fresh PE with one helper and
an exported caller for every other entry. They never execute this image.
To repeat a single case, use a release build and one test thread.

```powershell
$env:GHIDRA_RUST_INDEX_TEST_MIB = '32'
$env:GHIDRA_RUST_INDEX_TEST_FUNCTIONS = '64'
cargo test --release --locked -j1 --test project_index -- --ignored --exact measure_index_windows --test-threads=1 --nocapture
cargo test --release --locked -j1 --test project_index -- --ignored --exact measure_index_checkpoint_windows --test-threads=1 --nocapture
```

Each run of `measure_index_windows` includes a binary open, an embedded
save, a function render, a second save, a separate index session, a
project reopen, reference attachment and a cold record read. It also times
paging all callers of the helper, searching both fields for an absent
literal and searching pseudocode for `return`. Set `GHIDRA_RUST_INDEX_KEEP_SESSION=1` to retain the first worker
during the separate pass. An unset variable closes it first. The sampler
sums the test process and live descendants at each observation. Per-phase
figures omit samples that cross a phase boundary. The overall figures
retain them. A short phase may have no complete samples. The 20 ms
sampling interval plus enumeration time can miss short peaks. Summed
working sets can count shared pages more than once.

The checkpoint probe fixes the inventory at 64 entries. After warm-up it
alternates the order of four paired full and incremental embedded saves.
Each pair uses the same input and the same single comment edit. Both
files must reopen with matching annotations and image hashes. The probe
also times loading each file with and without a writer, then making the
first guarded replacement after reopen. This replacement must reuse zero
records from the opened database.
