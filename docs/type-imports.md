# Type imports and libraries

Open a binary or project and choose **View → Data Type Manager** (`Ctrl+T`).
Apply or revert any draft first. **Import…** opens a review. You can
leave with **Back to manager** at any point before applying. The program
bytes and source files stay unchanged.

## Try a header

Choose **C headers**, pick a destination category and paste these declarations.

```c
typedef struct Node Node;
typedef int (*Visit)(Node *item, void *context);
enum State { READY = 1, DONE = 1 << 1 };

#pragma pack(push, 1)
struct Node {
    uint16_t length;
    unsigned char active : 1, priority : 7;
    uint8_t tag[5];
    Node *next;
    Visit visit;
};
#pragma pack(pop)
```

1. Click **Parse and preview**. Check the ABI, pointer size and notices.
   On a 64-bit Windows or Linux program, select `Node` and look for `next`
   at offset 8, `visit` at 16, a size of 24 bytes and alignment of 1.
2. To import just the linked structure, click **None**, filter for `Node`,
   then **Select visible** and **Update preview**. Clear the filter.
   `Visit` comes along as a dependency. The unrelated `State` enum is skipped.
3. Compare the **Incoming** and **Result** layouts, then **Apply import**.
   Check **Uses** in the manager. **Undo** removes the batch and **Redo**
   restores it, including its source information.
4. Close the manager and save with `Ctrl+S`. Reopen the project, select
   `Node` and click **Source**. The digest and declaration line survive
   the round trip. To use a definition on a variable or mapped address,
   [apply a type](analysis.md#apply-a-type) with `T`.

### Use files from a local SDK or project

Use **Add header…** once per UTF-8 file. Place prerequisites first with
**Up**. Each file is read when selected. Remove and add it again after
editing it elsewhere. Pasted declarations follow the files. For a complete
example, add [shared.h](../tests/fixtures/type_import/shared.h) and then
[frame.h](../tests/fixtures/type_import/frame.h). Inspect `Frame` and
`Queue` to see a nested union, flexible tail, pointer to an array and
callback table. [unsupported.h](../tests/fixtures/type_import/unsupported.h)
demonstrates a diagnostic that blocks the whole batch.

Only the text supplied here is parsed. The importer never searches for
additional files, downloads an include, runs a compiler or executes commands
from a header. With preprocessing off, each file starts with natural packing.
`#include` produces a
notice, even if the file was added explicitly. The reader recognizes
`#pragma once`, an outer `#ifndef` guard with a matching `#define` and
`#endif`, and the packing syntax below. This default mode skips macro
expansion and conditional evaluation. Supply declarations for the intended target,
replace constants with integers or enumerators, and omit unrelated code.
Raw SDK header trees often depend on preprocessing and will need excerpts.
Use only headers and definitions you have permission to use and share.

Names declared in the batch can refer to earlier declarations. Structure
and union tags can refer forward. A project type in the destination takes
precedence over a same-named type elsewhere. Otherwise a project name must
be unambiguous. Referenced local types are pinned to the reviewed project
snapshot. A forward used by value needs a complete definition. For example,
import **Windows SDK subset** first to use `OVERLAPPED` and `DWORD` in
`struct Request { OVERLAPPED io; DWORD flags; };`.

## Preprocess selected headers

Enable **Preprocess selected headers** under **C headers**. Pasted text
becomes the root when present. Otherwise the first selected file is the
root. The remaining files are available to literal `#include "name.h"` and
`#include <name.h>` directives by exact, unique basename. An active include
of a missing file blocks the batch. Unused selections produce a notice.

Try [selected.h](../tests/fixtures/type_import/selected.h) first and
[slot.h](../tests/fixtures/type_import/slot.h) second with the paste box
empty. **Parse and preview** should show a five-byte packed `Slot` and a
`RegisterBank` of 40 bytes on Windows x64, 64 on x86-64 Darwin or Linux,
and 24 on Windows x86. Repeated inclusion respects `#pragma once`.

The preprocessor supports comments, backslash line splices, include guards,
object macros, simple nonvariadic function macros on one logical line,
`#undef`, `#pragma pack` and integer `#if` expressions with `defined`,
`#ifdef`, `#ifndef`, `#elif`, `#else` and `#endif`. In `#if` and `#elif`,
the operators `&&`, `||` and `?:` evaluate only the required operands.
The ABI supplies scalar sizes, little-endian byte order, architecture
and platform macros. Examples include `_WIN32`, `_WIN64`, `_M_X64`,
`__APPLE__`, `__LP64__`, `__BYTE_ORDER__`, `__SIZEOF_WCHAR_T__` and
`__SIZEOF_POINTER__`. ELF uses Linux target definitions. No host
environment or compiler version is assumed.

Stringification, token pasting, computed includes, include probes and
compiler pragmas that could trigger other processing are unsupported.
Macros cannot introduce new directives. A failing active `#error`,
unsupported active directive, invalid expansion or exhausted budget blocks
the batch. Simplify headers that rely on full compiler preprocessing.
The source history records the original declaration or invocation line
and a batch digest covering the ABI and every ordered input name and text.

## Recover debug types

1. Enable **Analysis → Use debug info**. For a PE companion choose
   [Load PDB…](analysis.md#local-pdb-files). For Mach-O, check the
   [matching dSYM](analysis.md#mach-o-companions).
2. Choose **Import… → Debug info** and **Review embedded DWARF** or
   **Review loaded companion**. Check source details, notices, the
   destination and the proposed names. The worker reads the active
   immutable snapshot. The review has no symbol search path.
3. Review the selection and dependencies. Debug imports default to
   **Rename incoming** on a conflict. Existing labels, assignments and
   function signatures stay in place. Apply the batch as a single type
   edit. Undo and redo include its source history and respect dependencies
   such as a prototype that still uses the type.

Reviewable records include structures, classes represented as structures,
unions and enums. Supported fields include scalars, pointers, arrays with
constant bounds, nested records, bitfields with known storage and
nonvirtual base subobjects with fixed offsets. DWARF enum recovery checks
the encoding against the referenced integer base, including signed and
unsigned forms of plain `char`. Function pointers can
preserve a fixed C or C++ callback signature with unnamed parameters.
Variadic, unspecified and member function pointers are unsupported.
Recursive pointers use local type IDs. A forward declaration resolves only
to an unambiguous definition in the same scope. Inspect the comments for original names,
generated names and inferred alignments before embedding a recovered
layout in another record.

Incomplete or unrepresentable layouts may remain opaque declarations.
Examples include dynamic member locations, virtual bases, reversed byte
order, conflicting bit locations, inconsistent field or array sizes and
invalid overlaps. Methods and static members add no data
fields. Recovery does not reconstruct source-level C++ behavior.
The worker bounds a review to 65,536 type nodes, 12,288 member and callback
parameter entries, 2,048 named or generated records, 64 notices and the
8 MiB store limit.
Inspect partial results before applying. DWARF DIE offsets and PDB TPI
indices are recorded with the source SHA-256. These describe the source
of a copy and never authorize reopening a file.

## Review and conflicts

The initial preview selects all source definitions. The filter changes
which rows you see. **Select visible** adds the filtered rows to the
selection. Unchecked dependencies can still be required. Check **Action**
and **Local name** to see which names will be used. **Project** shows the
current definition when one matches. Review **Conflicts only** before a
large import.

| Choice | Effect on a different definition at the same name and category |
| --- | --- |
| Complete forwards or rename | Complete a compatible opaque type in place, keep an existing definition for a matching forward, or create a new name. This is the default. |
| Rename incoming | Preserve the local type and add the incoming one with a unique `_conflictN` suffix. |
| Keep project | Bind incoming references to the existing local definition. Check the resulting sizes and offsets. |
| Replace project | Preserve the local ID and replace its definition. Existing users and assignments see the change. |

Equivalent definitions are reused with their local comments and history.
Equivalence accounts for referenced records and recursive types. For example,
when you complete a forward declaration, a pointer alias that already refers to
its local ID can stay in place. **This type** overrides a conflict choice for
one row. **Use group** removes the override. Changing the group policy
resets the individual overrides.
After a change, **Update preview** recomputes dependencies and validates
layouts and applied types together. An invalid assignment span, unresolved
name or unsupported layout blocks the edit. Correct it or choose a
different policy. Explicit replacements require **Apply and replace**.
**Up to date** means there is nothing to publish. Reopening a preview is
required if the project or selection changes.

## Reuse types in another project

1. Select a project definition or category. Click **Export…**. Choose the
   selected type, current category and children, or all project types. Give
   the library a display name and semantic version such as `2.1.0`.
2. **Preview export** lists selected definitions and additional dependencies,
   including those reached through pointers and callbacks. Check the names,
   comments and source history before sharing. The export excludes binary
   bytes, application addresses, assignments and annotation sidecars.
3. Choose **Save library…** and a new `.grtypes` filename. Saving verifies
   the analyzed snapshot, protects the input files and refuses to overwrite
   an existing file. Give each release its own filename.
4. Open another binary with the same ABI. In **Import… → Type library**,
   choose the destination, then **Open .grtypes…**. Check the release and
   review the proposed copies. Source categories are recreated under the
   destination as needed. References use independent project-local IDs.

Moving, changing or deleting a library cannot update an imported definition.
To adopt another release, import it explicitly and review the differences.
There is no search path, automatic upgrade or access to remote archives.
The native format is independent of Ghidra's `.gdt` archives.

## Included collections

**Standard types** offers the following original Apache-2.0 models from
[data/types](../data/types/). An unavailable set shows the ABI mismatch on
hover. The Windows collection is version `1.1.0`. The others are `1.0.0`.

| Collection | Where it applies | Examples |
| --- | --- | --- |
| Common C | All supported type ABIs | Integer aliases, `size_t`, `div_t`, opaque `FILE` and comparators |
| Linux (glibc) | Linux ELF | Buffers, time and sockets. i386 uses default 32-bit time and file offsets. |
| ELF | Linux ELF | 32- and 64-bit file, program and section headers, symbols and relocations |
| Mach-O | Supported Darwin layouts | Mach headers, segments, sections and symbols |
| Windows SDK subset | x86, x64 and ARM64 Windows | Handles, strings, process and module entries, file and memory information, register contexts, debug events, PE32 and PE32+ headers, directories and callbacks |

The PE collection includes import thunks, bound and delayed imports,
resources, TLS and the CLR header. Unqualified names such as
`IMAGE_THUNK_DATA` and `IMAGE_TLS_DIRECTORY` follow the program's bitness.
Encoded addresses and RVAs remain integers. The models do not follow
offsets or variable-length tails, and bit flags may share a raw word.

To inspect a Windows exception, select `EXCEPTION_POINTERS`. Its dependencies
include the program architecture's `CONTEXT`. For the x86 state of a WOW64
thread, select `WOW64_CONTEXT` instead. The models show one view of
overlapping registers. On x64 use `FltSave.XmmRegisters`. On ARM64 use
`X[29]` and `X[30]` for the frame and link registers. Extended processor
state outside the fixed context is not modeled.

These are selected analysis models. Opaque handles share pointer storage.
They omit SDK macros, implementations and proprietary headers. Verify any
compiler options that change packing, alignment, enum widths or typedefs.
Libraries require an exact ABI match, even across platforms with the same
pointer width. A text header is interpreted for the open binary. Its
original build settings cannot be inferred from text alone.

## Declaration support and limits

- The reader accepts C scalar spellings, compatible built-in aliases,
  typedefs, pointers, comma-separated declarators, fixed arrays, flexible
  trailing members, nested structures and unions, anonymous members,
  bitfields and enums with optional integer bases. It assigns stable
  project names to anonymous records and disambiguates colliding tag names.
- Integer expressions support earlier enumerators, integer literals,
  simple character constants, parentheses, arithmetic, shifts and bitwise
  operators. Invalid widths, signed overflow and division by zero are
  diagnosed. Use a fixed base for wide Windows enums.
- `#pragma pack(n)`, `pack()`, `pack(push[, n])` and `pack(pop)` accept
  packing limits of 1, 2, 4, 8 or 16. Balance pushes in each file.
  Selected GNU packing and alignment attributes, `__declspec(align(n))`
  and `_Alignas(n)` are supported. GNU packed layouts are unavailable on
  MSVC targets.
- Prototypes become named function types. They do not apply signatures
  to program functions. Function pointers and supported calling conventions
  are checked against the ABI. An unnamed function parameter such as
  `int (Word)` with a visible typedef `Word` becomes a pointer of type
  `int (*)(Word)`. Empty parameter lists mean `(void)`. The review reports
  omitted qualifiers such as `const` and `volatile`.
- In default mode, macros, conditionals beyond an outer guard and line
  continuations require simplification. In both modes C++ constructs,
  initializers, function bodies, variable-length arrays, casts
  and `sizeof` expressions require simplified declarations. Parser errors
  identify the file and position where possible. Fatal errors discard the
  batch. Repeated notices are grouped per input and capped at 64.

Header processing runs on a background thread within the desktop process.
The parser accepts up to 32 inputs totaling 2 MiB and 200,000 tokens,
including at most 32 KiB of pasted text. Declaration nesting is limited to
16 levels, constant expressions to 24 and packing pushes to 32. The project
store limits also apply, including 16,384 named records, 4,096 fields or
enumerators per definition, and an 8 MiB encoded type document.

Preprocessing allows 128 file visits at depth 16, 8,192 directives,
32 nested conditional levels, 16 KiB per logical line, 2,048 macros,
256 replacement tokens per macro, 32 parameters and 24 expansion passes.
Intermediate work is limited to 800,000 copied tokens and 8 MiB of token
text. Expanded input still has to fit the ordinary parser limits.

## Persistence and integrity

The `.grtypes` v1 file begins with a JSON envelope of at most 2,048 bytes
followed by a line feed. The manifest identifies the format, ABI, name,
release and length of the definition document. The remaining optional
document stores source history. SHA-256 covers the serialized manifest,
line feed and both documents. The loader checks lengths, records,
references, layouts and source metadata before presenting a review.
Checksums detect accidental changes. They cannot authenticate authors.

Each imported definition records a basename or collection label, SHA-256,
declaration line where applicable, and release for collections and
libraries. **Source** tracks local edits and earlier edits through up to
eight imports. The 4 MiB history budget is separate from definitions.
Exports that cannot retain that history fail. Header contents and source
paths are unnecessary after import.

Projects retain this metadata in the version 9 or 10 `type_sources` record,
using a version 1 document bound to `types` by the project's type context.
Older projects need no conversion before import. The desktop rejects
extensions it cannot preserve. [Project format rules](analysis.md#project-formats-and-saved-analysis)
describe saves without extensions. Type assignments still use the existing
worker representation. Saving JSON annotations alone excludes types and
their source history.
