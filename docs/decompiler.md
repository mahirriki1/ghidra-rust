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
  declarations. Foreground colors still show syntax. An occurrence without
  an engine address has no linked instruction. Double-click a resolved
  call name to navigate and use Back to return.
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
| Stack definition, use or address taken | An operation in the final analysis refers to an exclusive stack slot. Offsets are signed in the engine's stack address space. A use can occur after the value was moved into a register. |
| Field offset with a question mark | Constant offsets from one pointer input have non-overlapping accesses of different widths at distinct instructions, including a base access. A repeated width alone cannot distinguish an array. |
| Possible table slot | An indirect call loads a constant slot through a second pointer loaded from the receiver. The runtime type and destination can still be unknown. |
| Call target with a question mark | A constant in this basic block or a checked read-only pointer slot leads to a known executable entry. Hover for the source of the hint. |

The panel shows one witness per access kind and offset. A candidate layout
can omit padding, tail members and paths the engine did not recover. Access
width does not establish signedness, pointer identity or source-language
type. For address-taken stack variables the panel reports the size of the
engine's storage, which can include padding or several array elements. A
narrower operation at the same base is labeled with the bytes it uses.
An indexed access traced to the same input can suppress a proposed
layout, even when the input also has mixed-width accesses at fixed offsets.
The worker excludes protected types and signature-owned parameters
from field inference. No suggestion changes a name, prototype or type.

Choose **Draft…** beside a candidate's base field to review its offsets in
the [Data Type Manager](analysis.md#data-type-manager). The new draft uses
undefined byte widths and preserves gaps. Its size is a lower bound. Review alignment,
member names and types before **Apply**. Applying creates a type definition.
To assign it, select the variable and press **T** to choose a pointer to the
new type. Existing assignments and verified names take precedence. Refresh
saved pseudocode before creating a draft.

An inferred call can be followed from **Evidence**, Graph or either Listing
scope. In pseudocode, right-click an expression mapped to just one such
call and choose **Go to inferred target**. This action does not add a
direct cross-reference or a discovered function.
The bounded pass resets at basic-block boundaries, calls, unsupported
instructions and internal branches. Partial register writes invalidate the
overlapping value. An exact, pointer-sized stack spill can survive a reload
in that block. Unknown memory writes and overlapping stores invalidate it.
A constant table index can be followed only if the
loaded pointer and final slot both come from checked read-only storage.
Writable and imported slots do not supply targets. An
unresolved call remains available for inspection.

## Inspect native C++ tables

Choose **Evidence → C++ tables → Find C++ tables** when the worker is idle.
Open a candidate, then select a slot offset to inspect its bytes in Listing.
A known method opens in the regular function view. Other executable addresses
are shown as unconfirmed entries. The browser lists candidate slots even when
an implementation appears under an analyst-provided name. After scanning,
**Evidence → Function** links an inferred indirect call back to a table
when both the source slot address and method address match. A shared method
name or a slot number alone cannot establish that link.

**Base candidate** links a primary table to another primary table when
metadata verifies one non-virtual root base at offset zero. MSVC needs
matching type and hierarchy descriptors. ELF needs the appropriate
class and single-inheritance type-info relocations and an exact base
pointer. Ambiguity or a limited scan suppresses the link.

- For MSVC PE images, the worker checks a read-only address point, complete
  object locator, self-reference where applicable, hierarchy and base-class
  records, and the matching type descriptor. Construction displacements are
  skipped. The contiguous executable prefix is a candidate extent.
- For x86-64 ELF, primary Itanium ABI tables need a sized vtable symbol,
  zero offset to top, a matching RTTI name, read-only storage and supported
  pointer encodings. Unavailable, conflicting or preemptible relocations
  can prevent recovery. A stripped image can lack the required name.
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

The [Windows builder](../scripts/build-windows.ps1) builds the original PE
DLLs at `/Od` and `/O2`, plus a `/GR-` negative case without class RTTI.
To run just the fixture tests from
a native x64 MSVC setup, pass a disposable directory and the path of
`vcvars64.bat` to [the fixture script](../scripts/build-decompiler-fixtures.ps1)
using `-FixtureDirectory` and `-Vcvars`. Add `-IncludeX86` on a system with
the x86 cross tools to exercise MSVC's 32-bit absolute RTTI references and
four-byte callback slots in the same native x64 worker. Set
`GHIDRA_RUST_TEST_DECOMPILER_PE` to that directory and run
`cargo test --locked --features test-hooks --test decompiler_native`.
On Linux x86-64 this test uses GCC and G++ to build two linked ELF images.
The Windows worker can also inspect cross-linked ELF fixtures named
`decompiler-O0.so` and `decompiler-O2.so` in
`GHIDRA_RUST_TEST_DECOMPILER_ELF`.

For the developer-only native scenario, build with `--features capture`,
set `GHIDRA_RUST_CAPTURE_TO` to a disposable PPM path and
`GHIDRA_RUST_CAPTURE_DECOMPILER` to a new disposable `.grproj` path.
Start that build with `decompiler-Od.dll`. It drives the desktop worker,
selection, pins, presentation edits, local rename and undo, history,
refresh and project save/reopen. Remove the generated files after checking.
Do not distribute a test or capture build.

## Behavioral references

The Rust implementation uses the public decompiler engine API. The
following Ghidra 12.2 sources informed the evidence rules and interactions.

- Decompiler's `ClangVariableToken`, `HighlightDefinedUseAction`,
  `ConvertConstantAction` and `CloneDecompilerAction` illustrate token
  identity, display choices and independent function views.
- SoftwareModeling's `HighVariable`, `HighLocal` and `EquateSymbol`
  distinguish storage and value identity from printed text.
- `FillOutStructureHelper` and `NewFunctionStackAnalysisCmd` illustrate
  offset evidence and protection of existing storage definitions.
- Base's `RTTI1DataType` through `RTTI4DataType` and the Decompiler
  class-recovery scripts `RTTIWindowsClassRecoverer` and
  `RTTIGccClassRecoverer` describe how hierarchy records and type-info
  pointers relate to tables.

The supported subset and limits above apply independently of the Java
tools. Neither Java nor Python is required to use the features.
