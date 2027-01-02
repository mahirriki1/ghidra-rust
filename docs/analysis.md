# Analysis coverage

Ghidra Rust analyzes linked binaries in a disposable worker. Discovery is
bounded and reports partial results when it runs out of work budget or cannot
resolve code. Use the status-bar warning indicator for details.
[Supported inputs](architectures.md)

## Desktop workflows

Use the [desktop workspace guide](desktop-workspaces.md) to configure
shortcuts and docking, switch programs and compare versions. The shortcuts
below are the defaults. **F1** shows active assignments.

### Listing and graph

- **Listing → Program** shows sections, known functions, decoded instructions,
  typed data and undefined bytes in address order. Bodies near the viewport load in the
  background. Switch to **Function** to see only the current function.
- Click the Listing to use arrows and Page Up/Down. Home/End jump to the ends
  of the current function, section, expanded byte run or expanded typed object.
  Ctrl+Home/End jump to the ends of the Program listing. Enter expands or
  collapses byte runs and typed objects that have members. Pausing the cursor
  on a function row updates the Graph and Decompiler. Cursor movement adds no history.
- In the graph, pan and zoom or select **Fit** for an overview and **Entry**
  for readable entry code. The minimap recenters the view. **Legend** explains
  edge labels, and the warning menu explains incomplete graphs.
- Selecting an instruction or pseudocode uses the engine's address mappings.
  Several instructions can share one expression, and optimized-away
  instructions can have no visible counterpart.
- Double-click a resolved call to follow it. In the Listing, double-click
  also follows branches with one known destination. Back/Forward restore prior locations. Ctrl+Up/Down go to the
  previous/next known function by address.

### Working with pseudocode

Use **Pin** to keep a function tab, the gutter arrows to fold blocks, and
the arrows beside a selected variable's occurrence count to visit its uses.
Right-click a verified integer for display options. **Evidence → Function**
links candidate fields and stack accesses to the operations that supplied
them. **Evidence → C++ tables** scans the current image on request.
[Decompiler controls and evidence limits](decompiler.md)

### Editing the listing

Right-click a row in **Listing → Program**, a function in the tree or a
row in **Functions**. **Edit → Edit listing…** starts from the current
selection. For an exact byte range, drag across bytes in **Hex / Memory
Map** and choose **Edit listing…**. Addresses are hexadecimal. The end
address is the first byte after the selection. For example, `401020..401024`
covers four bytes. Edits change the project and leave the input untouched.

- **Disassemble…** decodes one instruction or the exact range in address
  order. An undefined gap defaults to one instruction. A range must fit in
  one executable, file-backed section. ARM, AArch64, MIPS32 and PowerPC
  need four-byte alignment. Thumb and RISC-V with RVC accept two-byte
  alignment. A region's processor mode determines its instruction widths.
  An invalid opcode, clipped final instruction or overlap rejects the whole
  edit. The worker never invents a function for a standalone instruction.
- **Define data…** creates a scalar or an array of the selected element type.
  Use **T** on the result to assign a project type. Clear existing code first.
  In an executable section the entire object must fit in bytes reserved by
  clearing or defining data. The reservation remains after clearing a type.
- **Define string…** previews ASCII, Latin-1, UTF-8, UTF-16 or UTF-32.
  Select little- or big-endian order for UTF-16 and UTF-32. In terminated
  mode the end address limits the scan. The definition stops after the
  first complete zero code unit. In fixed mode all bytes belong to the
  string, including embedded zeros. An odd UTF-16 byte count, missing
  terminator or malformed code point blocks the edit. **Preview** checks
  the entire value and shows up to 512 UTF-8 bytes of escaped text.
  Verify the length, then choose **Define string**.
- **Define pointer / table…** reads 16-, 32- or 64-bit absolute values in
  either byte order. Use the pointer count or an exact multiple of the slot
  width. Preview first. Expand a table with Enter, then use Enter or
  **Follow pointer** on a slot. **X** shows the incoming slot addresses
  even before discovery. Null and unmapped values have no links. The
  decompiler receives unsigned storage for big-endian slots. It does not
  reinterpret them as native little-endian pointers.
- **Define array…** accepts fixed-size built-ins and project types,
  including padded structures. Leave dimensions empty to infer the
  element count or enter up to eight positive sizes such as `2 × 3`.
  The outermost dimension comes first. The ABI layout including any
  padding must fit the selection exactly. Expand the array to see
  the full indices of each element. In a `2 × 3` array of 16-bit
  integers, `[1][2]` starts ten bytes after the base.
- **Clear code / data…** requires whole instructions and whole typed objects.
  A click on a field defaults to its enclosing object. The affected
  bytes stay undefined across refresh, discovery and reopen. A scanned
  string may still appear in search results without defining the bytes.
  Use **Allow automatic analysis…** on some or all of the cleared interval
  to release that decision, or **Disassemble…** to make executable bytes
  code again. Labels, comments and decoded notes stay at their addresses.
  Clear a formatted object before assigning a different interpretation.
- **Create function…** starts by following control flow from a listing row
  or using the exact selection from Hex. You can switch modes before
  applying. **Edit function body…** keeps the entry fixed. Enter one
  `start..end` pair per line in address order, including the entry
  instruction. Ranges can be disjoint. A graph shows disconnected blocks
  without adding edges, subject to the usual 128-block graph limit.
  Choosing automatic recovery again follows flow beyond the old body,
  respecting other definitions. Refresh keeps the saved boundaries.
  Pseudocode follows reachable paths and can end in
  an artificial halt where a boundary cuts flow. Shrinking a body leaves
  unambiguous excluded instructions in the listing.
- **Remove function…** keeps unambiguous instructions, labels and comments.
  Signature and local overrides stay with their original address and may
  apply again if the function is recreated. Discovery can report incoming
  calls to the removed entry, marks coverage partial and skips promotion of
  that target. To move an entry, remove the old function and create a new one.

A range cannot take another active entry, split an instruction or take a
known instruction from another function body. Shrink or remove that function
first. If two automatic functions decode overlapping bytes differently, the
surviving function keeps its interpretation when you shrink or remove the
other one. An explicitly defined body takes precedence over later automatic
recovery. The worker checks the complete proposal against the opened image
again before adoption. A failed edit leaves prior definitions in place.
After a change, the desktop checks cached instruction spans, control-flow
targets, direct calls, mapped globals and reference endpoints. Independent
views stay in the cache. A background pass schedules the affected known
functions in batches of up to 128, without promoting new entries. Cancel from
**Analysis → Cancel analysis** to keep the edit and stop the remaining
walks. Changing the active selection or editing the project can invalidate
a pending result. Affected views outside this pass reload on demand.
The pass is partial and can retain saved evidence. Original worker budget
counts may include work on superseded rows. If the old totals cannot be
validated for the retained subset, that subset is omitted. Use
**Analysis → Discover functions** for a fresh whole-program pass.

Use **Ctrl+Z** to undo the last project edit and **Ctrl+Y** or
**Ctrl+Shift+Z** to redo it. Listing definitions, types, annotations,
local renames, signatures and constant display changes share one chronological
history per program. Constant display changes are session-only and do not
make the saved project dirty. A new
committed edit drops redo. A rejected proposal leaves it available.
The session holds up to 32 steps and 4 MiB of edit records, subject to
the separate type-snapshot budget. Save with **Ctrl+S** to persist the
definitions. Undo and redo stacks end when the project closes.
Loading changed JSON notes drops redo and retires undo for replaced notes,
local names or signatures. Independent listing and type edits stay available.
If a new label conflicts with a removed function's saved name, the desktop
retires that removal and earlier listing and type steps together.

A disassembly or function edit accepts up to 64 KiB and 2,048 instructions,
with at most 128 ranges per body. A project can retain 32,768 manually defined
instructions and 4,096 entries each for instruction runs, cleared spans, body
parts and removed entries, subject to a combined 480 KiB encoded limit.
Clearing one whole typed object may exceed the ordinary 64 KiB range limit.
Strings and pointers must fit in a single file-backed section, up to
64 KiB per selection. A project can hold up to 4,096 explicit formats,
1 MiB of string extents and 32,768 pointer slots within the listing
document and type-store limits.

### Go to an address

Press **G** or use the toolbar address field. Whole addresses and exact names
are tried first. Use hexadecimal addresses such as `401000` or `0x401000`.
For a named base, `main+20-4` adds hex `20` and subtracts hex `4`. Use up to
16 offset terms. An exact name such as `operator+` or `next-1` still works.

Use `file(4620)` or `file(0x120c)` to go to the same file byte. File offsets
are decimal by default and must map to exactly one loaded section. The status
bar shows the current file offset where available. See
[Program-listing destinations](#program-listing-destinations) for where jumps land.

### Tables and file chooser

- **Functions**, **Imports**, **Exports**, **Strings**, and **References**
  support column sorting. Click a heading again to reverse the sort and a
  third time to restore the original order. Use **Copy row** for tab-separated
  visible fields.
- Right-click a row or pseudocode token for actions on that item. Listing
  menus include navigation, Hex, references, annotations, and copy commands.
  Hidden tabs and controls move into **»** or **⋯** in narrow panes.
- In the file chooser, Ctrl+L edits the path, Enter opens the selected item,
  and Backspace goes up. Places and recent folders provide shortcuts. A
  directory lists up to 4,096 entries. If it shows **Partial**, type the path
  to reach an omitted file. On Windows, paths must be on local drives.

## Auto analysis

Choose **Analysis → Auto analyze…** to run strings, optional FindCrypt, and
function discovery in that order. Discovery and strings are enabled initially.
Navigation takes priority over background work. **Cancel analysis** stops the
remaining steps. Committed discovery stays available and can be resumed with
**Discover functions**. **Rediscover from scratch** starts a new run.

## Confirmed calls and functions

Discovery starts from the entry point and functions established by symbols,
exports, and supported runtime metadata. It follows decoded direct calls to
valid code addresses, excluding calls to their own fallthrough. Unknown
indirect targets and address constants do not create functions. Shared
libraries without an entry point open at a known function when available.

Detected conventional UPX PE stubs disable discovery and decompilation. You can
still inspect the listing, graph, strings, and bytes.

## No-return calls

Recognized calls such as `exit`, `abort`, and `ExitProcess` show
**[no return]** and end their graph block. Recognition uses original symbols,
verified import stubs, or supported import slots. Other branches can still
reach subsequent code. Analyst labels never establish return behavior.
[Name lists and policy](../data/no-return/README.md)

For x86-64 ELF, a direct call can also show **[no return]** for a short
wrapper or a direct chain of two such wrappers. Hover the call for the terminal import address or slot.
A supported unwind range must describe a single straight-line body ending in
a call to an imported `exit`, `abort`, `stack_chk_fail`, `assert_fail`
or `fortify_fail` after name normalization. The call can use a named stub
or a verified import slot. A second pass follows only direct calls to
wrappers proven in the first pass. Earlier transfers, extra calls,
exception personalities and unresolved targets disqualify the wrapper. The
worker checks at most 128 bytes and 32 instructions per candidate, with a
shared 1,024-instruction budget per image. This inference never creates an
entry. Earlier x86-64 ELF projects recompute graphs, renders and discovery
because both ordinary and exceptional reachability can change.

For binaries compiled with `-fno-plt`, the worker recognizes selected
terminal imports through an aligned, file-backed global offset table slot
on a page protected by GNU RELRO. The loader must bind a strong function
import through one unambiguous `R_X86_64_GLOB_DAT` relocation. This also
covers `__cxa_throw` and `_Unwind_Resume` at the call site. The worker
applies a function-local no-return override to at most 4,096 decoded
call sites per image, including calls to wrappers that have no symbol
yet. A slot never becomes a code entry. Writable
pointers, unsupported relocations and weak symbols supply no such evidence.

The x86-64 walk follows the ordinary successor of exact `F3 A4` (REP
MOVSB) and `F3 AA` (REP STOSB) instructions. Their internal repetition
does not add machine-level branches. The next instruction is still subject
to all normal code and listing boundaries. Older x86-64 discovery and
graphs containing these instructions are refreshed.

## ELF exception metadata

The x86-64 ELF reader recognizes ordinary `zR` and common `zPLR` frame
records with PC-relative four-byte code ranges. For `zPLR` it accepts the
indirect PC-relative personality plus PC-relative LSDA used by PIE builds,
or the four-byte absolute pair used by non-PIE GCC. It never executes a
personality or resolves catch types. Call-site offsets may use ULEB128,
unsigned two-byte or unsigned four-byte fields with an omitted LPStart.
A truncated row or out-of-frame landing pad rejects the table.

An orange **E** edge marks a possible exception transfer from a protected call
to a decoded landing pad within the same frame. A throw can have an **E**
edge without normal fallthrough. Discovery follows these edges and indexes
direct calls in handlers. The graph warns about partial exception coverage.
The Decompiler warning menu flags functions where pseudocode can omit
handlers. Inspect the graph for these paths.
Register constants stay within each block in these functions.

The worker accepts file-backed `.gcc_except_table` records with implicit
landing-pad base and ULEB128 call sites. It requires ordered, disjoint
ranges and a complete call inside a protected range. Unsupported or
malformed tables provide no edges. Overlapping or invalid frame records
can disable frame evidence for the image. Each metadata section is limited
to 16 MiB. The open-time scan shares 131,072 records across frames and call
sites and retains up to 2,048 landing-pad records per frame.

## Stripped ELF startup

For conventional dynamically linked x86-64 glibc ELF, the worker can recover
`main` from the entry point's call to `__libc_start_main`. It checks the
import relocation and the value passed in RDI. This yields a function entry
rather than a synthetic call reference. Static binaries, musl startup, and
other instruction sets fall outside this recovery.

## ELF pointers and tail boundaries

On x86-64 ELF, discovery can recover init/fini callbacks and targets from
aligned pointer runs in file-backed data. Ordinary runs need two distinct
targets, supported relocations or absolute addresses, and target starts
corroborated by a validated frame-description entry or a function-start
pattern. Accepted targets also need a complete, nonoverlapping walk.
Corroborated tail jumps produce graph edges without call references.
Unknown relocation formats and unsupported unwind records limit coverage.

## Function-start patterns

After known functions are processed, x86-64 ELF and PE discovery can scan for
GCC or Windows function-start patterns. A match needs an aligned address
outside established code and a complete walk without overlaps or unresolved
indirect jumps. Rules that require adjacent defined code or a minimum
instruction count are enforced. Optimized functions can be missed.
Hover the evidence marker in Functions to see why an entry was admitted.
[Pattern files and provenance](../data/function-starts/README.md)

## Switch tables

The worker can recover jump-table destinations through the engine's flow
analysis. Accepted destinations appear as `S` edges and let discovery examine
calls inside cases. If an outer case leads to another switch, the worker
keeps the inner table until it decodes the matching indirect jump. For
a stripped x86-64 ELF tail destination with frame evidence, it can use
tables from the calling function's engine analysis before admitting the
destination. The same complete walk and overlap checks still apply. Unknown
computed jumps remain unresolved. Switch destinations alone do not create
functions.

## Direct data accesses

Discovery records reads and writes to concrete, file-backed addresses. This
includes x86 absolute/RIP-relative accesses and AArch64 literal loads.
On all supported architectures, `Read*` and `Write*` in **Data references**
indicate a pointer derived from register values set by earlier instructions.
This covers AArch64 `ADRP; ADD; LDR` and x86 base-plus-index addressing
when the inputs are known. The full access must fit in one file-backed section.
An ordinary MIPS jump or branch preserves incoming register constants for
its delay slot. A linking transfer invalidates them and prevents the slot's
values from carrying through the call. Slot accesses belong to the slot PC.

Values can cross basic blocks on complete walks. At joins, all incoming
paths must agree on the register range and value. A loop can keep an invariant
pointer. A changing value is discarded before references are recorded. Calls
clear register knowledge, unsupported instructions act as barriers and a load
never supplies a known pointer. The worker falls back to block-local values
when flow is incomplete or the propagation budget runs out. It tracks at most
128 values and retains up to 16,384 p-code operations per function.

## Imports and exports

Browse imports grouped by library in the Symbol Tree or use the flat
**Imports** and **Exports** tabs in the Functions dock. Hover for raw names
and declaration details. An import opens its verified stub or, if none is
known, its slot. A code export opens as code and a data export goes to its
address. Forwarded and unresolved entries have no local destination.
Use **X** to query one exact location or choose among known stubs and slots.

| Format | Covered metadata and common gaps |
| --- | --- |
| PE | Named and ordinal imports, RVA-based delay declarations, export aliases, data exports, and forwarders. Older delay forms and many thunk shapes remain unresolved. |
| ELF | Dynamic symbols and versions, supported relocation slots, and conventional PLT and IBT stubs. A library dependency alone does not identify the owner of an import. |
| Thin Mach-O | External symbols, library ordinals, and indirect-symbol slots and stubs. Chained fixups, binding opcode programs, and export-trie-only entries are outside coverage. |

The table is rebuilt from the verified binary when a project opens. Its
header indicates **Loading**, **Partial**, or **Unavailable** when applicable.

## Address formation

Discovery can record concrete pointer-width addresses formed by instructions,
such as x86 `LEA` and AArch64 `ADR` or `ADRP; ADD`. It reports these as
**Address** references without a read/write width. Targets must be file-backed
and at or above `0x1000`. Some constants can match an address by coincidence.
Rows marked `Address*` use the same register propagation as reads and writes.

## References and progress

Press **X** or use **Xrefs to…** for the selected address, instruction target,
call token, or string. A string looks up its first byte. When several targets
are available, choose one. **References** shows confirmed calls.
**Data references** filters **All**, **Read**, **Write**, and **Address**.
Select a source to inspect the instruction that produced the evidence.

References only cover examined functions in committed batches. An empty list
can reflect incomplete coverage. The status bar shows activity, batch counts,
and omissions. Counts can increase as discovery finds more functions.

## ARM64 PE runtime metadata and import veneers

Supported packed and full unwind records supply primary function entries.
Fragments alone supply no entries. Conventional `ADRP; LDR; BR` veneers
at known entries can get names from verified import slots, while their runtime
branch remains unresolved. Parent links and unsupported unwind forms can make
coverage partial.

## Upstream provenance and remaining work

Call recovery and concrete data references adapt Ghidra's `FunctionAnalyzer`
and `SymbolicPropogator` at revision `9a723ce99952771b8368329503aa589ae233e916`.
Address formation adapts the Ghidra 12.2 `COPY`, `STORE`, and `INT_ADD`
cases in `SymbolicPropogator` at `8ca9077040cc43cd790babcfccf19475622a3e9a`.
The ARM64 PE reader follows Microsoft's exception-handling format.
[Upstream attribution](../NOTICE) ·
[Ghidra call analysis](https://github.com/NationalSecurityAgency/ghidra/blob/9a723ce99952771b8368329503aa589ae233e916/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/function/FunctionAnalyzer.java) ·
[Ghidra reference analysis](https://github.com/NationalSecurityAgency/ghidra/blob/9a723ce99952771b8368329503aa589ae233e916/Ghidra/Features/Base/src/main/java/ghidra/program/util/SymbolicPropogator.java) ·
[ARM64 exception handling](https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling?view=msvc-170)

Stripped cold fragments, cross-frame exception edges, multi-hop no-return inference
and indirect calls through loaded pointers can still be missed. Decompiler
and Function Graph coverage can differ. The [correctness corpus](analysis-correctness.md)
checks specific cases against source, symbols and decoded instruction addresses.

Graph and Listing mark inferred indirect calls with a question mark.
On x86-64 PE and ELF, a register constant can cross basic blocks when
all incoming paths agree, including loop back edges. A loaded pointer also
requires the same checked read-only slot. The destination must already be
a known executable function entry. **X** can query references to that
candidate. The hint adds no caller row and does not supply discovery,
no-return or prototype evidence. A confirmed slot read stays a data reference.

The worker reuses the displayed walk, retaining up to 8,192 p-code operations
and tracking up to 128 values per state. It budgets four passes over blocks,
edges, retained instructions and operations before replaying the final values.
Incomplete or disconnected graphs and exhausted propagation budgets fall
back to local evidence. Creating or restoring a function rechecks cached
unresolved calls on demand. Older projects refresh affected multi-block
graphs while retaining annotations. Discovery is recomputed on older x86-64
projects because repeated byte operations can now reach more code.

## Per-function session results

Revisiting a function can reuse its listing, graph, and pseudocode.
**Analysis → Refresh function** recomputes them with the current worker.
Compatible results survive worker restarts. Function renames, inventory changes,
and signature edits can invalidate results. Local renames invalidate that
function's pseudocode. Comments and decoded notes can reuse existing analysis.

The default [per-program budget](large-analysis.md#resource-budgets) is
64 MiB of accounted result allocations. The session can
evict entries once no view or job holds a reference. Pinning a decompiler
tab retains only navigation state. If retained results prevent admission,
the current view can still display uncached. Worker allocations, image copies,
temporary preparation, and uncached results also contribute to memory use.

### Values kept across direct calls

On x86-64 a compiler can load a return value into EAX before calling a
small helper. For example, a helper might update a status flag through a
pointer while leaving EAX untouched. When the caller returns that value,
the decompiler can now show the original constant and keep the helper call
as a separate, navigable operation.

The worker checks the direct call target against the instruction bytes.
It looks for a full RAX definition in the same basic block, then checks
every path through the helper for writes to RAX or any part of it,
including AL and AH. It accepts simple forward conditional branches and
ordinary returns. An explicit non-void return type takes precedence.
Indirect calls, nested calls, loops, unrecognized effects and incomplete
code keep the usual calling convention. The analysis assumes the original
code bytes remain in place at runtime.

Each pass considers at most 128 calls, 64 preceding p-code operations per
call and 64 instructions per helper. A shared budget limits call checks
and helper instruction decodes to 256 per pass. The same checks apply
when the worker repeats analysis for a custom local type.

### AArch64 return buffers

The ARM64 calling conventions can reserve `x8` for a return buffer.
For a direct call without a known prototype, the worker can rule out
that input when the callee overwrites it before reading it. A read of
the incoming `w8` also counts. A branch or an unsupported effect
before the overwrite leaves the engine's argument recovery unchanged.

The worker examines up to 128 call sites and 16 instructions at each
callee entry. It shares a budget of 256 call checks and instruction
decodes across at most eight argument recovery passes per analysis.
It leaves indirect calls, recursive calls to the same entry and locked
signatures alone.

## Annotations and signatures

- **L** renames functions, address labels, and supported locals. A local needs
  verified whole register or stack storage. When an override no longer
  matches, it stays saved and shows **not applied**.
- **;** opens an end-of-line comment. **Shift+;** opens a pre comment.
  After you click pseudocode, including indentation or trailing space, the
  editor uses an instruction whose first engine mapping is on that line.
  If none qualifies, the status bar reports the missing target. A fresh
  instruction selection in Listing or Graph restores address-based editing.
  [Comments, bookmarks and colors](analyst-workflow.md)
- **Signature…** edits the open function and updates direct calls to its
  exact entry. **T** on a parameter retypes the variable in this function only.

### Function prototypes

1. Open a known function and choose **Signature…** in the Decompiler. Start
   from the existing override or the inferred types. **Use definition…**
   copies a project function definition. Later changes to that template
   leave the address-owned copy alone.
2. Search for a built-in or project type. The picker shows its folder.
   Use **value** or add up to four native pointer levels. Choose `void` for
   no result. Name, add, remove or reorder up to 32 fixed parameters.
   For example, set a return type to `Meter*` to help the caller recover
   `next_meter(p, i)->bias`. Structures, unions, enums, typedefs, `float`
   and `double` are supported. Use pointers to forward declarations and
   named function types.
3. Choose the calling convention. The preview shows register names with
   byte counts, low pieces first, and stack offsets from the entry stack
   pointer. **indirect** means the ABI passes a pointer. A return **via**
   a hidden pointer can shift the register or stack slot of the first
   declared parameter. The editor keeps the declared parameter order.
   Some engine output shows the effective pointer or register pieces.
   Hover the override label or a direct call to see the formal declaration.
4. **Apply** starts a fresh worker. It verifies the binary, entry, types and
   installed storage before committing the edit. Known direct callers use
   these inputs and results on reanalysis, even if opened before the callee.
   Explicit prototypes take precedence over debug information. **Remove override** restores
   inference or eligible debug types. **Ctrl+Z** undoes a committed change.

| Image | Supported choices and storage |
| --- | --- |
| x86-64 ELF | System V integer and SSE registers, mixed two-piece records, whole-argument stack spills, or Microsoft x64 |
| x86-64 Mach-O | System V storage with Darwin LP64 layouts, including 8-byte `long` and pointers |
| x86-64 PE | Microsoft x64 positional integer and FP registers, shadow space, indirect records and explicit-object `__thiscall`. Definitions marked `__cdecl`, `__stdcall` or `__fastcall` use the Microsoft x64 ABI |
| x86 ELF | `__cdecl` and GCC `regparm(1)` through `regparm(3)` |
| x86 PE | `__stdcall`, `__cdecl`, `__fastcall` and explicit-object `__thiscall` |
| x86 Mach-O | C convention with Darwin layout |
| AArch64 ELF, ARM64 PE and Apple arm64 | Platform ABI with homogeneous FP aggregates, x8 result pointers and platform stack alignment. ELF also offers explicit AAPCS64 |
| RV32 and RV64 ELF with RVC | [RISC-V psABI](architectures.md#risc-v-elf-and-signatures) ILP32D or LP64D with FP arguments, split values, indirect records and named variadic prefixes |

The x86 models handle x87 float results, EDX:EAX pairs and fixed stack
cleanup. For `__thiscall`, provide the object pointer first.

On x86-64 ELF and PE, select **Variadic (…)** for a named fixed prefix,
or choose an explicit register in each argument row. These modes require
integer or pointer arguments, a scalar or void result and a non-member ABI.
Variadic tails use the engine's call analysis. No format-string inference or
floating-point duplication is promised. Explicit arguments use distinct
volatile GPRs (RCX, RDX, R8–R11, plus RDI and RSI for System V). **Reset
argument storage** restores ABI allocation. The preview, worker, and Rust
`StoragePlan` use the same checked locations. `ArgumentMode` is an optional
extension to version 4 session signatures and version 9 or 10 projects.
Omitting it retains the old fixed layout and digest. Older readers reject
signatures using the extension.

Unsupported cases include arbitrary custom stack slots, extended precision,
by-value arrays, flexible or bitfield records, over-aligned objects beyond
16 bytes and member-function aggregate returns. Use pointers for unsupported
record layouts. The editor also rejects ambiguous x86 register conventions
with hidden results, wide or aggregate arguments in GCC register slots,
single floating-field aggregate results on i386 Darwin and layouts
exceeding the compiler model's stack resource. It does not infer
indirect call targets from names or apply a prototype to a similarly named
function. A project allows 1,024 overrides, 4,096 parameters total and 480 KiB
of encoded signatures.

Named types stay linked by ID. Editing a field, alias or another dependency
rechecks affected storage and invalidates callers, graph results and discovery.
The Data Type Manager rejects deletion of a required type or an incompatible
layout change, including through type undo. Remove the use in **Signature…**
first. Local names and types remain saved but require the same verified
function, storage and analysis identity to reapply.

## Debug information

The worker can use DWARF and PDB function prototypes to recover parameter
names, parameter types and return types. Functions without a usable prototype
keep the decompiler's inferred signature. You can also
[review and import declarations](type-imports.md#recover-debug-types)
without changing any prototype.

### What is read

- **Sources** include uncompressed DWARF in an ELF, PE or Mach-O image,
  a matching [local PDB](#local-pdb-files) for PE and a matching
  [dSYM](#mach-o-companions) for baseline arm64 or x86-64 Mach-O.
- **Automatic prototypes** can use integers, characters, booleans, floats,
  pointers and aliases.
  A pointer to a named structure, union, or class shows the name with an
  opaque one-byte pointee, so pointer arithmetic works as for `void *`.
  To use recovered fields, import the layout and apply that project type
  with **T** or **Signature…**. The automatic pass never creates assignments.
- **Limits** exclude automatic prototypes with aggregates passed by value,
  variadic functions, compressed or split DWARF, separate ELF debug files and local variable
  recovery. Partial data may still yield names or reviewable records.
- Assembler, GCC/G++ `-g1`, and Rust `debuginfo=1` usually give names and
  locations without types, so those functions keep inferred signatures. This
  includes Rust's precompiled standard library when it ships limited debug
  info. A missing return type means `void` only in a typed source unit, and
  every parameter needs an explicit type. An LTO entry can take its types
  from a matching typed source unit.

### When a prototype applies

A prototype needs an exact known function entry in executable file-backed
code. DWARF also needs a matching original function symbol of up to 256
bytes. PDB procedures use validated PE section and offset pairs. The engine
assigns storage from the binary's default ABI, so every register input the
decompiler sees must lie inside a declared parameter's default storage. Stack,
segment, and return-address registers are exempt. On x86-32, the decoded
return stack adjustment must also match, including the Windows stdcall pop.

Inference stays in place for:

- GCC clones such as `.isra`, `.constprop`, `.part`, `.cold`, and
  `.lto_priv`, and names that conflict with their abstract origin
- constant-propagated parameters, ambiguous entries, and unsupported types
- other calling conventions, including GCC conventions with no DWARF marker
- malformed or unsupported records, and any exhausted budget

Applied user signatures take precedence. Embedded DWARF takes priority
over a companion at a shared entry. Verified local renames apply afterwards.

### In the desktop

The Decompiler shows the ordinary inferred render first. If debug data could improve
it, one optional render may then replace the text and mappings in place. The
function, selected address, scroll position, and history stay put. If only
callees improve, the function keeps its own inferred signature. The label
above the Decompiler shows **Debug info signature** or **Inferred signature**.

**Analysis → Use debug info** is on by default and saved per project.
Changing it restarts the worker and recomputes pseudocode. A verified result
that can be reused opens directly, as does a reopened project view.
**Refresh function** renders anew with the current prototype decisions.
Saving while optional work runs saves the inferred view shown at that moment.

Projects bind pseudocode to the active debug rules and source. Embedded
DWARF uses `debug-dwarf-v8`. The `debug-pdb-v3` key also covers the PDB GUID,
age and file SHA-256. A changed debug state invalidates saved pseudocode.
Graphs, discovery, annotations and imported definitions stay available.

### Local PDB files

1. Open a PE image and choose **Analysis → Load PDB…**. Select a local
   `.pdb` file of at most 128 MiB. The headless equivalent is the host
   option `--debug-info PATH`. No PDB is chosen automatically. The loader
   ignores the filename in the image, including network paths, and never
   queries a symbol server or opens a referenced type server.
2. Check **Analysis** for the matching companion, a partial index or a
   rejection reason. Hover for source details. Inspect the Functions pane
   for PDB names at known entries. These names are searchable aliases
   and preserve analyst labels. **Unload PDB** drops the selection.
3. Choose **Data Type Manager → Import… → Debug info → Review loaded
   companion** for type definitions. Save a project to keep the copies.
   Select the file again after reopening to use its debug prototypes.

The worker requires a single bounded RSDS CodeView record, a matching
GUID and age in a PDB 7 (MSF 7) information stream, and matching age and
machine in the debug information stream (DBI) when present. A rejection
reports the first failed check, such as a GUID or age mismatch, unsupported
directory, or inconsistent DBI machine type. The desktop
or headless controller independently verifies the selected file's digest.
These checks establish correspondence. They cannot authenticate a publisher.

The reader handles a subset of modern TPI type records and module procedure
symbols. Parameter names require matching type records and unambiguous
parameter evidence, including fixed x64 stack homes where available.
Aggregate names and enum bases must come from complete type headers.
Managed pointers and C++ member pointers supply no ordinary pointer type.
Parameters inside inlined calls and nested blocks are excluded. The reader
checks scope ends and limits nesting to 64 scopes. Procedure IDs and public
symbols can supply names alone. Missing symbol data can leave usable
declarations. An incomplete module scan disables PDB prototypes because
duplicate entries could be hidden. Legacy NB10, OMAP address remapping,
member function prototypes and external type resolution are unsupported.
A mismatched PDB leaves embedded debug data or inference available.

| PDB work | Limit |
| --- | --- |
| MSF directory | 4 MiB, 65,535 streams |
| Type information | 32 MiB, 524,288 TPI records |
| Debug information | 16 MiB DBI, 16,384 modules |
| Symbol input | 32 MiB across module streams, 16 MiB for the shared symbol stream, 500,000 records in total |
| Retained symbols | 8,192 known entries, 2 MiB for names and parameter evidence |

The separate [type review limits](type-imports.md#recover-debug-types)
apply to both PDB and DWARF. A saved render can be reused with an identical
copy of a selected companion. Selecting a PDB with the same GUID and age
but a different SHA-256 invalidates that render.

### Mach-O companions

For Mach-O the worker checks the adjacent
`<binary>.dSYM/Contents/Resources/DWARF/<name>` file. Use **Analysis → Load
debug info…** to choose another dSYM bundle or companion file. A companion
must match the binary's nonzero LC_UUID, architecture and baseline CPU
subtype (arm64 or x86-64) and be at most 128 MiB. Only the x86-64 LIB64
capability bit may differ between images. Both inputs must have
one UUID command. The worker checks at most 16,384 load commands and
4 MiB of command data per image. A universal companion may have up to
64 aligned, non-overlapping slices with exactly one match.

- The desktop resolves candidates off the GUI thread and rejects links,
  directories, and special files. On Linux the worker gets a read-only bind
  of the file that was already opened, not its pathname.
- Only the worker parses the companion. The desktop hashes it independently.
- Projects save the companion's path, UUID, and SHA-256, which the signature
  label shows. Reopening verifies an automatically found companion again.
  Any other companion must be selected again; saved paths are hints.
- With debug info off, no companion is opened or read.

### How optional work runs

A single-threaded Linux worker runs optional work in a disposable fork.
Windows and threaded workers use a fresh, single-use sibling worker started by
the desktop or headless controller. The sibling verifies the image and debug
state, then replays names, applied project types and signatures. Before
applying any prototype, it checks that its ordinary render and caller
evidence match the primary's. If they differ, the primary's render stays.

| Budget | Limit |
| --- | --- |
| All optional work | Ends 3 seconds before the 30-second request deadline |
| Fork | Also ends at 3× the ordinary render time, at least 3 seconds, after that render. Needs over 1 second of CPU allowance left |
| Sibling setup | Covers waiting for an earlier sibling to exit, startup, Open, and replay. Starts when the inferred view is published: 2 seconds at first, then twice the image's measured setup time, between 1 and 5 seconds |
| Sibling render | 3× the ordinary render time, at least 3 seconds, once the sibling is ready |

A setup that uses its whole budget never shortens the next one. A phase with
less than a millisecond left sends nothing. A result is accepted only before
its render deadline. While an earlier sibling is still exiting, the desktop
checks again on each repaint without blocking.

A fork shares clean memory pages with the primary worker. A sibling holds its
own copy of the binary, any companion, and engine state, so both processes
count toward memory use. Linux callee probes can briefly add a third process.
The opt-in `performance` host trace, enabled with `GHIDRA_RUST_PERF_DIR`,
records each sibling phase and the one reason it was cut off.

### Warnings

Optional work that cannot finish keeps the inferred render and never saves a
per-function skip.

| Warning | Meaning |
| --- | --- |
| `Debug prototype is unverified` | Optional work did not finish. A later view or Refresh can apply the prototype |
| `Some callee debug prototypes are unverified` | The same, for prototypes of called functions |
| `Debug setup timed out` | The sibling's setup budget ran out. Nothing is recorded, and Refresh can still upgrade |
| `Callee debug prototypes omitted because this render lost argument evidence` | Callee prototypes dropped a real argument, so they were removed |
| `Debug prototype omitted because this render lost argument evidence` | The function's own prototype dropped a real argument |
| `Debug prototypes not applied: no isolated debug render in this worker` | A raw worker request could not fork for optional work |
| `Debug prototypes skipped for this function after a decompiler error` | The debug render failed in the engine; the inferred render is kept |
| `Debug prototypes skipped for this function after a worker failure` | A skip saved by an earlier version |

If the worker exits or times out during Open with debug info on, the app
tries once with debug info off. A successful fallback adds a warning and
projects keep the disabled setting until you turn it back on. A rejected
reply, an engine error or a lost response reader stops Open without a retry.
An unsuccessful replacement Open leaves the previous debug setting intact.

If the worker stops (including at its CPU limit) or times out before it
returns usable pseudocode, the function is rendered once more in a fresh
worker with inference only. That stop doesn't show that debug info was the
cause, so no skip is recorded and the project is not marked modified.
Rejected replies, engine errors, and cancellations are not retried, and
navigating away drops a pending retry. Skips saved by earlier versions, up to
1,024 functions, still apply. Turning **Use debug info** back on clears them.

If an optional debug render loses its result, the inferred pseudocode stays
available. The desktop also stops waiting for stalled graph layout after
30 seconds and for pseudocode preparation at the request deadline. It
discards late output from abandoned jobs. Navigate away and back, or use
**Refresh function** when available to try the function again. These
deadlines bound the wait for results. They cannot terminate a stuck thread
inside the desktop or recover a blocked graphics driver.

### Caller evidence

A callee's prototype can change how the engine recovers a caller's other call
arguments. In libfprint-2, one callee prototype made
`fp_device_async_initable_init_async` lose its fifth parameter and an
argument of an unrelated `g_task_new` call. The ordinary render therefore
records which entry inputs have a real use and where each call and return
operand's value comes from.

An operand counts as evidence only if the machine code in its block prepares
its ABI slot, for example `mov rcx, r8`, a reload of a spilled value, or a
matching immediate. A forwarded parameter with its own real use also counts.
The scan starts at the block's first instruction, or at most 64 instructions
before the call in a long block. A render with debug prototypes must keep
every such operand at the same machine address and slot. Arguments past a
newly locked callee's declared parameters may disappear.

If callee prototypes lose evidence, or the evidence is incomplete, they are
removed and the function renders once more with only its own prototype. A
confirmed loss from the function's own prototype also removes it. In
libssl.so.1.1, `SSL_enable_ct` lost the line-number argument of an
`ERR_put_error` call this way. Stack-passed arguments, such as x86-32 and the
fifth and later Win64 arguments, are not yet checked. Capture is bounded to
16,384 def-use edges, depth 16, 4,096 operands, and 512 lifted instructions
per scan window or 16,384 per function.

### Decisions and reuse

Each function with a debug prototype is undecided, provisional, verified, or rejected. A
callee accepted while rendering a caller is provisional. Callers use it, but
it shows **Debug info signature** only after its own render passes the locked
input check. Two expired direct verifications or one engine error reject it.
The locked render checks inputs a second time because return locks can erase
the code that uses an input. A return-type difference alone keeps the debug
type, since inference can misread a tail call.

On Linux, callee probes batch up to 32 undecided direct callees into one
child. The batch covers at most half the function's instruction count (512 to
4,096), 1,024 instructions per callee, and 2 seconds of wall time. Each probe
gets 250 ms of CPU and the child 2 seconds in total. A sibling uses only
verified or provisional callees and leaves the rest until those functions are
opened.

The desktop and headless controllers hold the decisions and apply a result's
changes only after accepting the current request. A cancelled or superseded
result changes nothing. Clean, verified renders are kept for reuse, up to 64
entries and 8 MiB, with a 2 MiB limit per entry. They are reused only while
the function, its call dependencies, names, and signatures still match. PE
images bypass this optional render cache because import handling can change
the engine's symbols. Completed function results have separate cache checks.

### DWARF limits

| Item | Limit |
| --- | --- |
| Index | 65,536 units, 8,000,000 DIEs, nesting depth 255, function-inventory size |
| Abbreviations | 1 MiB and 4,096 entries per table, 64 attributes each, 64 MiB of cached metadata |
| Attribute work | 16,000,000 preflight specifications, 64,000,000 evaluations |
| Encodings | 16 KiB and 64 attributes per DIE, with totals of 128 MiB, 64,000,000 attributes and 8,000,000 records |
| Per prototype | 32 parameters, 256 type nodes at depth 16, 4 reference hops, a 262,144-DIE child scan |
| Names | 256 bytes for linkage and function names, 64 bytes for parameter and type names |
| Parameter locations | 64 records and 8 KiB per list, 256 records and 32 KiB per function |
| Lazy validation | 8 MiB, 1,000,000 attributes, and 262,144 records per prototype |

Every unit's encodings are checked before any DIE is decoded, and a bad unit
is skipped whole. Indirect forms and oversized strings, blocks, or numbers are
rejected. Prototype work never reads line programs or file tables. A malformed
abbreviation table loses only its own units. An exhausted budget reports
**Partial** and keeps inference. Validation certificates take at most about
77 MiB per image. [Form and encoding rules](../src/debug_info/encodings.rs)

### Known limitations

- After renaming a function while data is selected, the Decompiler keeps the
  old name until that function is shown again.
- Some functions make the engine loop when rendered a second time in the same
  worker, with or without debug info, so debug renders run only in a child.
- Caller pseudocode already rendered with a later rejected callee prototype
  stays until refreshed.
- On Linux, debug-on decompiling of every function in libssl.so.1.1 and
  libfprint-2 took about 2.4× and 2.6× the debug-off time in raw-worker runs
  on 2026-11-18. Most of the difference is the optional work after the
  ordinary render. These numbers say nothing about Windows.

## Strings and byte inspection

**Strings** scans ASCII and printable-ASCII UTF-16LE. The character minimum
defaults to six and can be set from four to 64. Increase it and rescan to reduce
noise. A truncated preview can still have a known full byte length.

**Hex / Memory Map** shows mapped sections in 4 KiB pages. Use **VA (hex)**
to jump, click or Shift-click to select bytes, and use **Decode selection**
to transform them. Headers, overlays, and live process memory lie outside
this view. Zero-fill has no file offset. [Decode and FindCrypt](crypto-signatures.md)

### Listing evidence

Program scope shows each undefined gap as a `??` row. Enter or double-click
expands up to 64 KiB into byte rows. Repeat on a byte row to collapse its run.
Undefined zero-filled rows do not expand. [Applied types](#apply-a-type)
can describe both file-backed and zero-filled data.

Import slots, recovered absolute pointer entries, and scanned strings can
appear on undefined rows. Check the hover text for their evidence. A pointer
entry can open its function, and **Show in Hex** selects the file-backed bytes
of a row. Pointer-table evidence is rebuilt by discovery after reopening a project.

### Program-listing destinations

Known code entries or observed instructions open in their function. Go To
opens a standalone manual instruction in **Program** scope. In that scope,
other mapped addresses generally land at the exact row.
A jump into undefined bytes expands the relevant pages, and a zero-filled
tail can get a row at that address without reading any bytes. An address
inside a decoded instruction usually opens in Hex. **Show in Listing** from
Hex instead selects the containing instruction and records the prior Hex
selection for Back.

In **Function** scope, Go and memory-search results without a known code
destination open in Hex. Expanded runs, Hex selections, and search results
last for the session.

## Search

[Search extensions](desktop-extensions.md) add reviewed, reusable searches
to the command palette. They use the same domains and limits as these dialogs.

| Search | What it covers |
| --- | --- |
| **Memory** (`S`) | File-backed mapped sections. Enter space-separated hex bytes with optional `??` wildcards, literal ASCII, or UTF-16LE. A match stays within one section. |
| **Program text** (`Ctrl+F`) | Literal matches in loaded names, imports, exports, labels, comments, and string previews. Listing text and pseudocode are outside this search. |

Double-click a result or press Enter to open its location. Results can be
**Partial** if a source is unavailable, loading, or over budget. Program-text
results go **Stale** when the underlying text changes. Search again to refresh.

## Data Type Manager

With a binary or project open, choose **View → Data Type Manager** or press
`Ctrl+T`. On macOS, use Command in place of Ctrl for the manager shortcuts.
Filter the tree by name or kind. **Built-ins** shows the C spelling, size
and alignment for the open binary. Select a category before using **New**
to create a definition inside it. Change a category's parent to move its
contents together.

### Build a structure

1. Click **+ Structure** and name it `Node`. Rename the first field to `tag`.
   Click its type and select `uint8_t`.
2. Click **+ Field**, name the field `next`, and use **+ Pointer**. In the type
   picker, search for `self` and select `Node`. A structure can point to itself.
   Embedding itself by value would make its size unbounded.
3. Check the memory strip. On x86-64 ELF with natural packing, `next` starts at
   `0x08`. Seven padding bytes separate it from `tag`, for a total of 16 bytes.
   Change **Packing** to **Pack 1** and the pointer moves to `0x01`, for a
   total of 9 bytes. Click a segment to select its field. On a union, repeated
   clicks cycle through members covering that position.
4. Choose **Apply** or press `Ctrl+Enter`. Close the manager and save the project
   with `Ctrl+S` to keep the definition across sessions.

**Natural** uses the program's ABI. **Pack** limits member alignment and
**GNU packed** is available on supported ABIs. **Manual** copies a valid
layout's offsets, bit positions, size and alignment. Edit **Size** and
**Offset** by entering decimal or `0x` hexadecimal values. The same formats
work for array counts, bit widths and starting bits.
**Sort offsets** orders manual structure fields by byte and bit position.
Switching back to a computed layout recalculates offsets and size. **Bits**
sets an integer bitfield's width. The bit position counts from the least
significant bit. Only an unnamed computed bitfield may have width zero.

### Connect types and review changes

- Use the type picker for built-ins, nested project types and forward
  declarations. Each **+ Pointer** or **+ Array** wraps the current type.
  An array count of zero denotes a flexible member at the end of a structure.
  Select a layer to edit its count or pointer width, or remove it.
- **New** also creates unions, enums, typedefs, function signatures, opaque
  types and categories. Define an opaque structure or union in place to
  preserve references to its ID. **Uses** and **Used by** link directly
  related project definitions, including pointers and function parameters.
- Enter enum values in decimal or `0x`-prefixed hexadecimal. Inputs longer
  than 64 characters block **Apply** until you correct or reset the value.
- **Apply** validates the draft and its dependents together. An invalid
  layout leaves the project untouched. **Revert** discards a draft after
  confirmation. Before deleting a type, remove assignments and references
  from other definitions that use it. Delete a category only when it is empty.
- **Undo** and **Redo** in the manager are available when the next project
  step in that direction is a type edit. Close the manager and use
  **Edit** to undo or redo an intervening listing or annotation edit.
  Save the project as a
  `.grproj` file. Exporting annotations as JSON does not save types.

### Import and share types

Use **Import…** to add local C headers in order, paste declarations, choose
an ABI-compatible collection or open a `.grtypes` library. Check the notices,
select types and compare the incoming, current and proposed layouts.
**Update preview** checks changed choices. **Apply import** commits one
undoable edit. Click **Source** on a copied type to see its origin.
**Export…** previews the definitions and dependencies that will travel
with a library. See [Type imports and libraries](type-imports.md) for a
worked example, conflicts, supported syntax and limits.

### Apply a type

1. Select a variable in the **Decompiler**, a data row in **Listing → Program**,
   or a byte range in **Hex / Memory Map**. Press **T** or choose
   **Edit → Set data type…**. You can also right-click a variable or data
   row, or use **Set type…** in Hex.
2. Click the type name and search for a built-in or project definition.
   Press Enter for a single result or a unique exact name. If several
   categories contain the same name, click the row in the desired category.
   Use **+ Pointer** or **+ Array** to wrap the type.
   Check the resulting size and destination, then choose **Apply** or
   press **Ctrl+Enter**.
3. Save with **Ctrl+S**. To change or remove an assignment, select the name
   or address again, press **T** and choose another type or **Clear type**. The
   definition stays in the manager. **Undo** and **Redo** cover assignments
   and definition edits together.

**Variables.** Select a declaration or use with a verified stack or register
identity. The type must match the storage size. For example, create a
structure `Pair` with two `uint32_t` fields named `left` and `right`. For an
eight-byte pointer on x86-64, select `Pair` and click **+ Pointer**. When the
function reads the two fields, the engine can now print `p->left + p->right`.
A parameter assignment applies inside this function. To change what callers
see, use the separate signature editor.

The worker checks the function, storage and original analysis on each fresh
render. It skips assignments that no longer match a unique variable and
reports a warning. If a variable disappears during reanalysis with its new
type, the decompiler shows that result with a warning about the lost identity.
Open **Data Type Manager → Project → Applied types** to review, edit or clear
the assignment even if the original variable has disappeared.

**Globals.** In an expression like `record.right`, select `record` and
press **T** to edit the memory object at its base. The decompiler must
provide an unambiguous mapping to that data symbol. If the name has no
verified mapping, use the address in the Program Listing or Hex instead.
Refresh a saved result from an older release to recover these links.
If background analysis replaces the displayed code, click the global name
again before pressing **T**. A previous Hex selection stays in that pane.

**Memory.** The selected address, or the first selected byte in Hex, is the
base. The type determines the size. The entire object must fit inside one
mapped data section or one range reserved for data in file-backed executable
memory. Typed objects cannot overlap. A
selection inside an existing object edits the whole object. An assignment
changes project analysis only. The original file and live memory stay
unchanged.

In the Program Listing, press Enter or double-click to expand the top level
of a structure or array. Hover over a union for its alternatives. Scalar
previews need all bytes of the value available. Reference and string
evidence stays available even where a definition takes precedence in the
Listing. When a layout changes, the manager checks all affected assignments
before publishing it.

**Engine limits.** Some layouts can appear in the Listing even when the
decompiler cannot use them. Examples include union bitfields, unsupported
calling conventions and conflicts with existing global symbols. The importer
also limits the work needed to compare nested types or assign storage to
callback arguments. A small union with many nested alternatives can exceed
that limit even if it fits in memory. The engine
treats standalone `undefined1`, `undefined2`, `undefined4`, `undefined8` and
their aliases as size hints, so it skips those assignments. You can still
use them for fields, array elements and pointer targets. Check the decompiler
warnings and the manager's **Applied types** section. Flexible array tails
add no fixed bytes.

### Check the Windows x64 desktop

With the [Windows test fixture](windows.md#desktop-check) open, use
`Ctrl+T` and check the built-in table. For x64 PE, pointers are 8 bytes,
`long` is 4 bytes and `wchar_t` is 2 bytes. Follow the `Node` example
above. Apply the 16-byte natural layout, then apply **Pack 1** and confirm
the size is 9 bytes. Use **Undo** and **Redo** to check both offsets.
Reopen the packing menu and switch to **Manual**. Setting `next` to offset
`0` should flag an overlap and disable **Apply**. Revert the draft, close
the manager and save. Reopen the project and check that the packed
`Node*` field is still at `0x01` and the listing selection still works.

## Project formats and saved analysis

A `.grproj` file stores annotations, the known function inventory, selection,
view results, string and crypto scans, and committed discovery. It also keeps up
to 128 recent retained functions within a 16 MiB serialized result limit.
Missing components are recomputed on demand. The engine database and
session-only UI state are outside the snapshot.

[Project index](large-analysis.md) keeps a separate, resumable analysis of the
saved inventory. It loads individual functions on demand and supports text
search across saved disassembly and pseudocode, plus paged references.
Repeated saves can reuse unchanged project records. Each save still creates,
verifies and atomically publishes a complete independent project file.

**File → Include binary in project** is on initially. For an external project,
select the binary yourself on reopen. The app verifies its SHA-256. Saved
source paths are display hints. The desktop reads versions 1–8 and the
supported version 9 and 10 records described below.

[Expanded native images](architectures.md#projects-discovery-and-fixtures)
use version 10 even without extensions. It retains the version 9 record
vocabulary and binds the image interpretation to the cache fingerprint.
A fresh worker must confirm the same format, architecture, entry, section
ranges, ARM modes and loader options. A different raw map or universal
slice does not match even with identical input bytes. The original file
is embedded or explicitly selected on reopen. Version 10 does not change
the version 9 requirement for an extension record.

Version 9 requires at least one of three independent extension records.
This build supports all three and their combinations. Unknown records
block opening the project so a later save cannot discard them. The type
store and its optional source metadata share one integrity check.

| Record | When it is present |
| --- | --- |
| `listing` | Manual instructions, undefined ranges, string and pointer interpretations, edited bodies or removed entries. |
| `prototypes` | Extended function signatures stored separately from legacy annotations. |
| `type_sources` | Imported type provenance, which requires a corresponding `types` record. |

The `listing` record stores instruction lengths, address ranges and optional
string or pointer formats. Its typed objects must match the exact type,
base and extent in the type store. Previews and pointer targets are
reconstructed from the opened bytes.
Its SHA-256 must match `listing_context` in the project metadata. The
worker re-decodes instructions on reopen. The reader rejects mismatched
boundaries and any saved graph whose bytes disagree with those instructions.
Code-only edits do not require a type layout. Older versions start without
manual listing decisions.

If any signature uses an extended type or convention, the project stores
all overrides together in `prototypes` and uses annotation versions 4 through 7.
Otherwise scalar overrides stay inline, even when another extension requires
version 9. On images that do not require version 10, removing the last extended
override lets project saves use the older formats again. Without extensions, assignments select version 8,
including assignments of built-ins. Without assignments, saves use version 7
if the project has ever issued a type or category ID and version 6 otherwise.
Old IDs stay reserved.
Older releases may reject newer formats. Incompatible analysis caches are
dropped while annotations, type definitions and assignments are retained.
Projects saved before the switch, no-return and symbol updates need new
graphs, pseudocode and discovery results on all architectures. Inferred
wrappers and exception paths use optional fields so earlier readers can
skip them. Earlier x86-64 projects refresh discovery. ELF also refreshes all
graphs and renders because of changes to exception and no-return paths.
Other x86-64 images retire graphs containing the affected repeated byte
operations and older PE graphs with unresolved calls in multiple blocks.
Older direct-call fixes can also require a new pseudocode render.

The Rust project API groups changes with `ProjectData::edit_types` and rolls
back a failed edit. Call `set_local_type` with a verified `LocalIdentity` or
`set_memory_type` with the base address inside the edit. Pass `Some(ty)`
to assign a type and `None` to clear it. `undo_types` and `redo_types` use the same
session-local history, limited to 32 edits or 16 MiB of encoded snapshots.
Changes clear saved pseudocode, mappings and semantic information. Graphs and
discovery stay available unless a prototype changes. Older x86-32 projects
with manual signatures also rebuild callers to recover stack cleanup.
A project can store up to 4,096 typed
variables (64 per function) and 4,096 typed memory objects. Definitions,
categories and assignments share an 8 MiB limit. Layout validation uses the
binary's architecture and container. Thin x86-64 Mach-O uses Darwin LP64,
including 8-byte pointers and `long` and 16-byte storage and alignment for
`long double`. Its type libraries are separate from x86-64 ELF libraries.
Definitions stay in the project and are
excluded from JSON annotation exports.

The saved Listing address reopens in its known function or lands on its
Program row when possible. Reopening labels results **Saved analysis**.
**Refresh function** replaces saved listing/graph and pseudocode.
**Discover functions** starts fresh to replace saved discovery. The binary hash
checks file identity while the saved analysis retains its own provenance.

**Export annotations (JSON)…** and **Open annotations…** support sidecars.
Versions 1–4 remain readable. Sidecars keep signatures inline.
Annotation version 5 adds pre, post and plate comments, bookmarks, tags
and colors. Version 6 adds an independent `function_note` and optional
`note_colors` in end-of-line, pre, post, plate and function order. Each
color is either null or an RGB byte triple attached to nonempty text.
Version 7 adds reviewed region metadata and analyst references.
Older sessions keep their version until a new field is needed. These
versions retain the existing SQLite schema. Historical version 4
pre comments are migrated on read, including the earlier version 6 project
format. A version 9 project with extended signatures still requires the
separate prototypes record. Unknown annotation fields are rejected.
An override using named types includes their project IDs and a digest
of their transitive definitions. Import these sidecars into the matching
project. Missing or changed definitions reject the import. Use the full
project to transfer definitions and assignments.
Project saves and annotation exports verify the retained image before atomic
publication and protect the input binary from being overwritten.
[Analyst workflow](analyst-workflow.md) covers optional recovery copies
and reviewed imports from Ghidra XML, plus optional local Ghidra 12.2
conversion of packed programs and local project copies.

## Resource limits and trust boundaries

| Operation | Main limit |
| --- | --- |
| Binary / project / annotation JSON | 256 MiB / 352 MiB / 8 MiB |
| C declarations per batch | 32 inputs / 2 MiB / 200,000 tokens |
| Project types / source history | 8 MiB / 4 MiB, up to 8 source entries per type |
| Debugger trace | 4,096 stops / 32 MiB expanded records / 64 MiB on disk |
| Function inventory | 262,144 entries, with a separate name budget |
| Single function walk / graph | 2,048 instruction attempts / 128 displayed blocks |
| Discovery batch | 128 seeds / 16,384 decode attempts |
| Strings | 64 MiB scanned / 10,000 results |
| Memory search | 256-byte pattern / 256 MiB of mapped file-backed bytes / 10,000 results |
| Program-text search | 32 MiB of text scanned / 10,000 results |
| [Project index](large-analysis.md) | 512 MiB on disk by default / 10,000 text matches / 256 references per page |
| Decode | 64 KiB input or key / 256 KiB output |
| Pseudocode | 2 MiB per result |
| PE PDB or Mach-O dSYM companion file | 128 MiB |
| Worker request | 30 seconds wall time, including progress messages |

Linux isolates the analysis worker with bubblewrap. On Windows x64, managed
analysis workers run in separate AppContainers without network capabilities.
Windows jobs and watchdogs also limit resources. Use
trusted Windows inputs. The Windows x64 desktop and headless controller
isolate SQLite project reads. Linux reads project databases in the host.
Windows x64 desktop trace Open and Compare use a disposable AppContainer.
Linux reads traces in the desktop. Use trusted files even when a binary
hash matches. The debugger runs programs with your permissions.
[Linux isolation](linux.md#worker-isolation) · [Windows setup](windows.md) ·
[Trace files](tracing.md#format-and-limits)

The implementation defines the authoritative bounds and compatibility rules.
[Worker limits](../src/model.rs) · [Project validation](../src/project.rs) ·
[Annotation limits](../src/session.rs)
