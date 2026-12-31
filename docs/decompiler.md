# Working with pseudocode

## Keep your place

- Open a function and select **Pin** in the Decompiler. Select another
  function and pin it too. Switch tabs to revisit either function, even
  with **Auto** off. **Unpin** removes the current tab. The overflow menu
  holds controls that do not fit in a narrow pane.
- Each of the eight possible pins stores a function entry and the last
  selected instruction observed in its listing. A revisit restores that
  instruction only if it is still present. The ordinary result cache may
  evict the function and recompute it on demand.
- Click a verified local or global to underline occurrences of the same
  variable. The arrows in the title row step through occurrences, including
  declarations and folded lines. Steps skip the clipped suffix of a line
  longer than 2,000 characters. Foreground colors still show syntax. An
  occurrence without an engine address has no linked instruction.
  Double-click a resolved call name to navigate and use Back to return.
- Use the gutter arrows to fold multiline brace blocks. **Expand all**
  opens the current function's folded blocks. Moving to a mapped instruction,
  comment or variable occurrence reveals it through enclosing folds.
  **Copy** includes folded lines.
- Right-click an integer and choose hexadecimal, unsigned or signed decimal,
  binary, octal or a character where available. Each choice affects one
  occurrence. **Copy** and **Copy line** include the change. Use **Restore
  original display** or Undo to revert it. The worker must supply the value
  and byte width of the entire printed token. An expression that crosses an
  instruction mapping boundary cannot be reformatted.

Pins, folds and integer choices belong to the open session. Changing
presentation leaves the image and project annotations untouched. A changed
render can hide an old preference. Reopening the project clears these
preferences and loads any saved analysis with its usual provenance indicator.
Choose **Analysis → Refresh function** to recompute a saved view that lacks
newer evidence.

## Interpret the evidence

Open **Evidence → Function**. Select an operation address to reveal that
exact instruction in Listing and Graph. Addresses absent from the displayed
instruction set are disabled. Select a variable to highlight its printed
uses. Multiple operations can contribute to one printed expression.

| Observation | Interpretation |
| --- | --- |
| Stack definition, use or address taken | The final analysis identifies an exclusive stack slot. Offsets are signed in the engine's stack address space. A use can occur after the value was moved into a register. |
| Field offset with a question mark | Constant offsets from one pointer input have non-overlapping accesses of different widths at distinct instructions, including a base access. A repeated width alone cannot distinguish an array. |
| Possible table slot | An indirect call loads a constant slot through a second pointer loaded from the receiver. The runtime type and destination can still be unknown. |
| Call target with a question mark | A constant register value or a checked read-only pointer slot leads to a known executable entry. Hover for the source of the hint. |

The panel shows one witness per access kind and offset. A candidate layout
can omit padding, tail members and paths the engine did not recover. Access
width does not establish signedness, pointer identity or source-language
type. For address-taken stack variables the panel reports the size of the
engine's storage, which can include padding or several array elements. A
narrower operation at the same base is labeled with the bytes it uses.
On x86-64, the engine can move a stack assignment to the point where a call
consumes its address. A bounded check of the original entry block can recover
the earlier write address when the final analysis verifies the same base,
an address use and the matching access width. Overlapping initializers,
unknown writes and an exhausted entry-block scan can prevent that link.
This supplies an instruction to inspect in the evidence
panel. It never adds an address to an unmapped line of pseudocode.

On AArch64, a scratch value in `x8` may resemble a pointer to a large
return value. For untyped direct calls, the worker checks the original
`BL` and the start of the callee. If the callee unconditionally replaces
all eight bytes before reading any incoming byte, the engine can drop
that candidate argument. A branch, an opaque operation, an early read
or an incomplete instruction stops the check. It examines at most 16
instructions per callee prefix. Explicit signatures keep their storage.
Opening an older AArch64 project drops its cached pseudocode and mappings
while keeping compatible graphs and annotations.

An indexed access traced to the same input can suppress a proposed
layout, even when the input also has mixed-width accesses at fixed offsets.
If a branch chooses between two such inputs, the check considers both.
The worker excludes protected types and signature-owned parameters
from field inference. No suggestion changes a name, prototype or type.

Choose **Draft…** beside a candidate's base field to review its offsets in
the [Data Type Manager](analysis.md#data-type-manager). The new draft uses
undefined byte widths and preserves gaps. Its size is a lower bound. Review
alignment, member names and types before **Apply**. Applying creates a type definition.
To assign it, select the variable and press **T** to choose a pointer to the
new type. Existing assignments and verified names take precedence. Refresh
saved pseudocode before creating a draft.

An inferred call can be followed from **Evidence**, Graph or either Listing
scope. In pseudocode, right-click an expression mapped to just one such
call and choose **Go to inferred target**. **Back** returns to that exact
call, even when the expression has other mapped addresses. This action
does not add a direct cross-reference or a discovered function.

In x86-64 PE and ELF functions, a register value can cross a branch on a
complete graph. All paths into a join must agree on its width, value and
source slot. An invariant can survive a loop. A changing value, a missing
definition on one path or two different slots suppress the hint. Other
targets and partial walks use only evidence in the current block.

Calls, unsupported instructions and internal branches clear tracked values.
Partial register writes invalidate the overlapping value. An exact,
pointer-sized stack spill can survive a reload within one block. Unknown
memory writes and overlapping stores invalidate it.
A constant table index can be followed only if the
loaded pointer and final slot both come from checked read-only storage.
Writable and imported slots do not supply targets. PE import and
delay-import storage is excluded even when a name is absent or the
initial pointer names a local helper. Missing terminators, conflicting
delay tables or unsupported delay encodings suppress read-only PE
evidence. An unresolved call remains available for inspection.

## Inspect native C++ tables

Choose **Evidence → C++ tables → Find C++ tables** when the worker is idle.
Open a candidate, then select a slot offset or RTTI address to inspect
its bytes in the program listing. **Back** returns to the previous selection.
A known method opens in the regular function view. Other executable addresses
are shown as unconfirmed entries. The browser lists candidate slots even when
an implementation appears under an analyst-provided name. After scanning,
**Evidence → Function** links an inferred indirect call back to a table
when both the source slot address and method address match. Choose the
**Slot** button to open the table at that exact row. The row stays selected
while you scroll. A shared method name or a slot number alone cannot
establish that link.

**Base candidate** links a primary table to another primary table when
metadata verifies one non-virtual direct base at offset zero. MSVC needs
matching type and hierarchy descriptors for a root base. ELF needs the appropriate
class and single-inheritance type-info relocations and an exact base
pointer through at most eight links to a root. Ambiguity, cycles and
limited scans suppress links. Select **Shared target** or **Possible override**
to compare the same slot in the parent. Different addresses can include
thunks. Rust clients can use `Analyzer::class_tables` and
`ClassReport::base_method` to inspect the same freshly scanned evidence.

- For MSVC PE images, the worker checks a read-only address point, complete
  object locator, self-reference where applicable, hierarchy and base-class
  records, and the matching type descriptor, including its mapped
  `type_info` table pointer. Construction displacements are
  skipped. The contiguous executable prefix is a candidate extent.
- For x86-64 ELF, primary Itanium ABI tables need a sized vtable symbol,
  zero offset to top, a matching RTTI name, read-only storage and supported
  pointer encodings. Static and dynamic declarations of the same table
  must agree. Unavailable, conflicting or preemptible relocations can
  prevent recovery. A stripped image can lack the required name.
- Only simple names and namespace scopes are decoded. Generic callback arrays
  without the required class metadata, templates, complex encodings and
  RTTI-free tables can be absent. The scan is limited to 256 tables, 128
  slots per table and 4,096 slots overall. A limited scan is marked as such.
  It does not infer a full inheritance tree or match every dynamic receiver.

## Reproduce the checks

The original [C layout fixture](../tests/fixtures/decompiler_layout.c) and
[C++ class fixture](../tests/fixtures/decompiler_classes.cpp) cover recursion,
two virtual implementations, writable and read-only callbacks, arrays and a
mixed-width record. The [worker tests](../tests/decompiler_native.rs) compare
Graph with Listing and check genuine mappings using both optimization levels.
They also compare the first two slots of both class tables with the
independently exported method addresses, in declaration order. Two callers
load the same initial receiver through different storage. The read-only
case can suggest a method. The writable receiver must stay unresolved.

The [Windows builder](../scripts/build-windows.ps1) builds the original PE
DLLs at `/Od` and `/O2`, plus a `/GR-` negative case without class RTTI.
To run just the fixture tests from
a native x64 MSVC setup, pass a disposable directory and the path of
`vcvars64.bat` to [the fixture script](../scripts/build-decompiler-fixtures.ps1)
using `-FixtureDirectory` and `-Vcvars`. Add `-IncludeX86` on a system with
the x86 cross tools to exercise MSVC's 32-bit absolute RTTI references and
four-byte callback slots in the same native x64 worker. Optionally pass
`-Arm64Clang` and `-Arm64Linker` with paths to Clang and lld-link to
build the C fixture as freestanding ARM64 PE images at `-O0` and `-O2`.
The tests inspect those images without running ARM64 code. Set
`GHIDRA_RUST_TEST_DECOMPILER_PE` to that directory and run
`cargo test --locked --features test-hooks --test decompiler_native`.
On Linux x86-64 this test uses GCC and G++ to build two linked ELF images.
The Windows worker can also inspect cross-linked ELF fixtures named
`decompiler-O0.so` and `decompiler-O2.so` in
`GHIDRA_RUST_TEST_DECOMPILER_ELF`.

For the developer-only native scenario, build with `--features capture`,
set `GHIDRA_RUST_CAPTURE_TO` to a new disposable PPM path and
`GHIDRA_RUST_CAPTURE_DECOMPILER` to a new disposable `.grproj` path.
Start that build with `decompiler-Od.dll`. It drives the desktop worker,
selection, table-slot inspection, pins, presentation edits, local rename
and undo, callback and virtual-method navigation, history and refresh.
It saves and reopens a project, checks
that the retained local name survives, and verifies that the presentation
edits have cleared. The check waits for its worker to exit before closing
the reopened project and releasing its extracted image. Remove the generated
PPM and project after checking.
Do not distribute a test or capture build.

## Behavioral references

The Rust implementation uses the public decompiler engine API. The
following Ghidra 12.2 sources informed the evidence rules and interactions.

- Decompiler's `ClangVariableToken`, `HighlightDefinedUseAction`,
  `ConvertConstantAction` and `CloneDecompilerAction` illustrate token
  identity, display choices and independent function views.
- SoftwareModeling's `HighVariable`, `HighLocal` and `EquateSymbol`
  distinguish storage and value identity from printed text.
- The AArch64 compiler specifications, `ParamListStandard` and
  `HiddenReturnAssign` distinguish the dedicated return pointer register
  from ordinary input registers.
- `FillOutStructureHelper` and `NewFunctionStackAnalysisCmd` illustrate
  offset evidence and protection of existing storage definitions.
- Base's `DelayImportDescriptor` and `ImportAddressTableDataDirectory`
  distinguish loader-managed pointer tables from ordinary program data.
- Base's `RTTI0DataType` through `RTTI4DataType` and the Decompiler
  class-recovery scripts `RTTIWindowsClassRecoverer` and
  `RTTIGccClassRecoverer` describe how hierarchy records and type-info
  pointers relate to tables.

The supported subset and limits above apply independently of the Java
tools. Neither Java nor Python is required to use the features.

## Instruction evidence

The Function evidence panel and Rust `FunctionView::insights("x86-64")`
show up to 64 candidates from complete blocks within the first 2,048
instructions. The two addresses select the first and last instructions.
These observations are recomputed from the displayed graph, including
saved graphs, and share its provenance. They do not change the engine's
symbols or analyst annotations.

- A stack range spans a full RSP-relative MOV store to the last observed
  matching read. Another store starts a fresh range, even at the same offset.
  Width changes, other memory accesses, SP changes, address calculations,
  control flow and unsupported instructions end tracking. These are local
  storage lifetimes, not proof of separate source variables.
- Consecutive ascending loads through one stable register can suggest a
  mixed-width record with a minimum extent or a dense array of at least
  three elements. An eight-byte load immediately used as a memory base
  suggests a pointer field. Overlaps veto the layout. Padding, true array
  bounds, and object ownership remain unknown.

**Suggest** opens the local rename dialog with a role derived from the
current semantic accesses. Read-only and updated records, dispatch receivers
and address-taken stack values have separate suggestions. Conflicting roles,
owned parameters, manual edits, debug prototypes and name collisions suppress
the suggestion. Refresh saved code first. Rust clients can pass their current
local renames to `SemanticInfo::suggested_name`.

Adjacent register CMP and SETcc or CMOVcc instructions also show a Boolean
or conditional assignment in Function evidence. Signedness comes from the
condition code and register names retain operand width. A register copy
setting up the other arm of a conditional move can reveal a minimum or
maximum when both inputs agree with the comparison and remain intact. Values on the right
are the inputs to the sequence. Memory operands and intervening flag writes
do not qualify. This supplemental expression leaves printer text and
semantic token positions unchanged.

The same panel identifies short, complete x86-64 leaf implementations
consistent with System V `memcpy` or `memset` and Microsoft x64 `memcpy`.
These signatures use original byte-copy and fill routines. They include
argument moves, the byte-string operation, register restoration and the
return. The shown ABI describes the pattern. A match cannot identify a
specific library build or distinguish an equivalent handwritten helper.
No function is renamed.

## Windows import declarations

Hover over an import in the tree or Imports list for a Windows API
declaration hint. Rust callers can use `Import::windows_prototype` with the
image format and declared library table. The catalog covers 14 Kernel32
functions for files, handles, process/thread identity, modules and process
control plus User32 MessageBoxA/W. Matching requires a named PE slot, exact
export spelling and the declared DLL. Ordinal-only, unknown-owner and weak
imports are excluded. The hint describes a declaration, including for a
delay-loaded slot. It never installs a prototype or resolves a runtime call.
