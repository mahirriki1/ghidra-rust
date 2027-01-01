# Analyst workflow

## Comments, bookmarks and colors

Select a Listing instruction or click a mapped Decompiler line. Press
`;` to edit the end-of-line comment or `Shift+;` to start a pre comment.
The editor opens beneath the row, with a warm edge and the exact target
address. Hex and targets without a visible row use a floating editor.
Use the kind selector to switch drafts at the same address. The **Edit**
menu and command palette also offer all four comment kinds.

Choose **Color** to set a note color or return to the theme default. The star toggles
the address bookmark when you apply. Use **Preview** for `**bold**`,
inline code between backticks and links to mapped addresses such as
`0x401000`. Preview never opens external links or loads resources.
Formatting and links are a bounded preview of the saved plain text.

Press **Ctrl+Enter** or click **Apply comment** or **Update** to record
the edit. **Delete** clears just that note and its color. **Undo** reverses
the latest project edit. **Cancel** or **Esc** in the field discards the
current draft. Switching kinds, navigating or changing program tabs never
applies a draft. Keep up to 32 drafts per open program, one per address
and kind. Drafts stay in memory and are excluded from project saves,
exports and recovery. The desktop warns before discarding them on close.
If the saved value changed while you were editing, copy your draft,
cancel and reopen to review the current value.

Toggle **View → Annotations** or the toolbar **Annotate** button. The
searchable sidebar shows **All**, **Drafts** or **Bookmarks**. Select an
address or snippet to jump. On narrow desktops the list floats. Choose
**Manage…** to use the dockable editor, or **Edit bookmark, colors and
tags…** to edit markings directly. Bind unassigned actions in
**Configure shortcuts…**.

- **End of line** (`;`) follows the printed statement. If several
  instructions on one statement have end-of-line notes, they appear above
  it with their addresses so every note stays visible.
- **Pre** (`Shift+;`) appears above the statement.
- **Post** appears below it.
- **Plate** adds a heading before any pre comments.
- **Function note** is a separate collapsible note above the pseudocode.
  Add one there or choose the function note kind at a known entry.
  An entry can have both a plate and a function note.

Function Listing places plate and pre comments above an instruction,
end-of-line text beside it and post comments below. Arrow keys move
between instructions and page movement accounts for note rows.
Program Listing and Graph use compact previews. Hover an instruction in
Listing for more detail. The decompiler inserts display rows without rewriting
source, copied code or selection ranges. Double-click a comment to edit it.
An unmapped function entry can show a note above the declaration.
Other listing-only notes appear under **Comments without visible code**.

Clicking a pseudocode line picks an address anchored to its first printed
mapping. A mapped token takes precedence over other addresses on that line.
Clicks in whitespace can set the comment target without selecting machine
instructions. Blank lines and repeated-only mappings cannot borrow an old
selection. Pressing **L** in whitespace cannot rename a previously selected
variable or listing address. Select an instruction again to edit that address.
Replacing the pseudocode invalidates the old line target.

Click a hex or ASCII byte in **Hex** to edit comments and markings at that
byte while keeping the instruction selection. For a Shift-selected range,
the edit uses the lowest address. Clicking an already selected byte returns
editing to Hex after a pseudocode click. Scrolling and passive page loads
do not change the target.

Use **Bookmark** to assign a category and description at an address. The
address color overrides a function color on that instruction. Select a
known entry to assign a function color or up to 16 distinct comma-separated
tags. Choose **Apply markings**. Uncheck a bookmark or color, or clear
the tags, and apply again to remove it. A colored strip and a gold dot
mark rows. The decompiler shows up to three different address colors beside
a shared statement, using only the first genuine print mark of each
instruction. The graph marks readable instruction rows separately from the
debugger location. Hover and the annotation browser also identify markings
in text. Screen readers can read the four comment previews, bookmark,
tags and RGB values on instruction rows in both listing modes.

In **Manage…**, use the browser filter for an address, label, comment, bookmark category,
description or tag. Expand **Category and tag filters** to require exact,
case-sensitive names. Combine filters to restrict the results or choose
**Clear filters** to show all annotations. Select an
address to revisit it or **Edit** to open its annotations. Program text
search includes the four comment kinds and function notes. Undo and redo belong to the
current program. Save a project or export annotations to keep applied edits.

### Limits and compatibility

An annotation can contain one bookmark. Each comment has a 64 KiB limit.
Bookmark descriptions use up to 1,024 bytes. Categories and individual
tags use up to 80 bytes each. Existing limits of 10,000 addresses and
8 MiB of serialized annotation JSON apply across the collection.
Function tags and colors retain their exact entry address. If a function
disappears from the inventory, its marks do not move to another function.
A function note or per-note color requires annotation JSON version 6.
Versions 1–5 and the two historical uses of version 4 are described in
[Project formats](analysis.md#project-formats-and-saved-analysis).

## Autosave and recovery

Open **File → Autosave and recovery…**. Automatic copies are off by default.
Choose an interval for this open program and click **Apply**, or use
**Save copy now** for an immediate snapshot. Active and inactive programs
share one file job. A due copy waits for dialogs, file operations and
workspace changes. Applied edits trigger a copy. Moving around the listing
and refreshing analysis do not. Large function lists are copied across
frames. If an entry changes during preparation, the desktop restarts that
step before saving. Save the primary project separately.

Each copy uses the regular project format, binary fingerprint and protected
atomic save. It includes applied annotations, manual listing edits, types,
prototypes, selected listing address and debug settings. Analysis results,
the undo stack and uncommitted editor drafts are excluded. Check **Include
binary in recovery copy** to store the analyzed bytes locally. Otherwise
you must locate the matching binary on recovery. Keep the original binary
available for an external copy.

**Recover a copy…** starts in the recovery folder beside desktop settings.
Sort by **Modified** to find recent copies. If desktop settings cannot be
read or the folder is missing, choose a recovery project manually. This
still works when automatic saves are disabled. Select the binary if prompted.
Recovery opens an unsaved program. Use
**Save project as…** to choose a new destination. The desktop retains a
read handle to the chosen copy while this program is open. Moving it does
not prevent Save As or make the moved file available for replacement.
The original program and any other open projects remain protected.

Copies are retained on exit. The filename contains a prefix of the binary
SHA-256 and a creation timestamp. A program reuses one file during its
session. The desktop checks the last saved file identity, length and
modification time before replacing it. A changed destination stops autosave.
Review the files and **Create fresh copy** if needed. Move older files out
of the recovery folder before it reaches 64 entries. The desktop never
cleans up recovery files automatically.

If the file job ends unexpectedly, autosave stops for the affected program.
Your edits remain unsaved. Review the most recent copy and use **Create
fresh copy** or re-enable the interval after resolving the error. If the
whole app exits during a write, reopen the last published `.grproj`.
A leftover `.grproj-…` staging directory can contain incomplete data or
sensitive binary bytes. The desktop does not promote staging files on restart.

## Importing from Ghidra

Open the matching binary or ghidra-rust project first. Imports require the
automatic loader. A file hash alone cannot identify a raw firmware map or
a particular slice of a universal Mach-O file, even in a saved project. Choose
**File → Import Ghidra XML or project…** and select one source.

- For standard Ghidra 12.2 **XML**, include comments, bookmarks, symbols,
  functions, data types, memory map and markup as needed. Omit memory
  contents. The desktop reads XML natively and ignores file paths.
- For more complete metadata, run
  [GhidraMigration.java](../scripts/ghidra/GhidraMigration.java) in
  Ghidra 12.2 Script Manager and choose a **new** XML file. This export
  includes original offsets, compiler, program SHA-256, supported
  signatures, locals, user references, colors and function tags. Obtain
  the script from the matching source release.
- For a local **.gpr** with its sibling **.rep** directory, close Ghidra
  and select the marker file. Confirm conversion and choose the program
  from the copied local database. For a packed **.gzf**, select the
  packed program and confirm conversion. Both use the optional local
  bridge described below.

### Review destinations

Check the program and image base. For a matching declared SHA-256,
the importer intersects original file offsets with the open image's
file-backed sections. All intersections must agree on one signed
hexadecimal shift. Conflicting shifts or overlapping target file
ranges stop migration. Without evidence the initial shift is zero.
Standard XML memory-content offsets describe exported bytes and cannot
establish this shift. Enter an override only after verifying the layout.
Overrides that contradict file evidence are rejected. A declared digest
is a consistency check, not proof of origin.

Choose **Prepare review**. The same checked shift applies to annotations,
both reference endpoints, region starts and function entries. Stack
offsets and type member offsets stay relative. Unmapped destinations,
overflow and incomplete region spans are skipped. A simple notes-only
document without a base can open the annotation review directly.

**Review annotations and mappings** opens the field chooser. Select
additions and explicitly select any replacements. One Undo restores the
batch. Inspect accepted references and regions in the notes sidebar.
They describe analyst intent only. They do not change the worker's
mapping, executable ranges, permissions, bytes or inferred xrefs.
An address can have one reviewed region and up to 16 user references.
Review replaces the reference set at that address together. Standard XML
can omit the kind, shown as `UNSPECIFIED`. Conflicting, incomplete and
offset-based groups are skipped.

Use **Resume review…** to return between edits. Each accepted step is
independent. Closing the remaining review leaves accepted edits in place.
Save a **project** to retain imported definitions and local types.
Annotation JSON v7 adds `region` and `analyst_refs` only when needed and
does not change the SQLite container.

### Types, signatures and locals

- The type review requires an exact language and compiler. It uses the
  Data Type Manager's normal dependency, conflict and undo workflow.
  Check names, categories, sizes, offsets and alignment before applying.
  The adapter handles explicit structures, unions, enums, typedefs,
  function definitions, native pointers, arrays and named dependencies.
  Unsupported connected definitions are skipped together. Standard XML
  can omit alignment, enum signedness or a function definition's calling
  convention. Inspect defaults carefully. Dynamic types, bit fields,
  exotic pointers and opaque external libraries may be unavailable.
- The assisted and extended XML paths offer individual manual signatures
  at known entries for a matching binary and ABI. Native scalar and
  pointer parameters must agree with the compiler storage plan. Check
  the return location and parameter list before replacing a signature.
  For named types, import the definitions first and choose **Recheck
  project types**. A category, name or transitive definition mismatch
  blocks the edit. Variadic, custom storage and unrecognized register
  layouts require manual editing. The importer ignores standard XML
  prototype text because it lacks verified argument locations.
- Open and freshly decompile the function to review a local. Only a
  unique stack slot with matching width, first use zero and current
  engine identity qualifies. Register, reused and partial-lifetime
  candidates require manual review. Confirm the name separately from
  the proposed type. The local type editor uses the
  current live verification key. Standard XML alone lacks this evidence.

### Assisted conversion limits

Set `GHIDRA_RUST_GHIDRA_HOME` to the absolute root of a trusted official
Ghidra 12.2 installation and `JAVA_HOME` to a compatible JDK with
`javac` before launching the desktop. Only the optional conversion runs
Java. Use trusted local data. The helper runs under your account and
has **no filesystem or network sandbox**. It compiles the bundled
exporter, reads a private copy in immutable mode and never opens the
original program in Ghidra. It does not load project tools or scripts.
Shared repositories, linked programs and databases requiring upgrade
are outside this workflow.

The copy limit is 512 MiB, 8,192 entries and 16 directory levels.
The chooser lists up to 512 local programs. Each subprocess has a
two-minute timeout. Canceling stops the current conversion without
applying changes. The helper needs a recorded executable SHA-256.
The extended reader admits up to 120,000 retained elements and
attributes and 8 MiB of attribute text, with up to 4,096 type records.
Use smaller exports for large programs.

The reader accepts UTF-8 PROGRAM XML up to 16 MiB and checks the declared
processor language and byte order when supplied. It reads primary
user-defined symbol names, pre, post, plate and end-of-line comments,
regular function comments as plates, and bookmark categories and
descriptions. It skips unsupported address spaces, unmapped addresses,
repeatable comments, non-primary symbols and invalid values. Conflicting
values for the same address and field exclude that field from review.
Identical duplicates are folded together.

The import runs in a background file job. It accepts the inert PROGRAM
element and attribute declarations used by the exporter. The reader
limits nesting to 32 levels, with up to 500,000 events and 512 KiB of
input per event. It rejects additional namespaces, external entities and
unsupported declarations. It never follows paths in the XML or loads
exported memory bytes or cached analysis.

### Optional Ghidra tags and colors

Ghidra 12.2 omits function tags and listing background colors from its
standard PROGRAM XML. The optional exporter is available in the project
source tree at `scripts/ghidra/ExportAnalystMarks.java`. Portable packages
include this guide and the importer. To export tags and colors, obtain
the script from the matching source release. Open **Script Manager** in
Ghidra and add the script's folder to its script directories.
Select up to 65,536 addresses in the listing,
including the entries of any tagged functions. Run **ExportAnalystMarks**
and choose a new XML file. The script reads the selection without
changing the program. It requires a recorded executable SHA-256.

Choose **File → Import Ghidra XML or project…** in ghidra-rust and open this file.
The importer checks the declared digest and processor against the open
program. A matching declaration does not authenticate the file. Check
the image base and destinations before accepting any changes. Tags
require an existing function entry. Each colored address counts as one
field. RGB colors become address colors, with no inferred function
ranges or transparency. Overlay and non-default address spaces are
skipped. Export smaller selections if a review would exceed its limits.
Reading XML requires neither Java nor Ghidra.

## Moving notes to another build

Open both versions in separate program tabs. Visit the functions of
interest and refresh saved results. Run **Analysis → Compare programs…**
and open **Structure**. The [comparison guide](desktop-workspaces.md#compare-programs)
explains which graphs qualify and how the matcher treats changed code.

Select a pair and choose a review direction. The desktop activates the
destination and shows the original and corresponding instructions. The
proposal uses only exact instruction starts paired by the graph traversal.
Tags, function colors and function notes require matching entries.
Review each comment and its color together. Accepting default color clears
the previous note color. Labels, comments,
bookmarks and address colors can follow paired instructions. Decoded
buffers, prototypes, local variables, types and listing definitions stay
with the original program.

## Review and apply

The review starts with every field unchecked. Choose a row to inspect
current and proposed values. For long values, use **Next page** and
**Previous page** to read both sides. Quoted text shows escapes for
line breaks, hidden controls, double quotes and backslashes. **Copy full
value** copies the original text. **Select additions** checks visible empty
fields, excluding instructions with different bytes. Check **Replace**
individually for each existing value, including names in the function
inventory. A checked bookmark or tag list replaces the whole field.
Changing the filter keeps earlier selections. **Clear selection** unchecks
all fields.

Click **Apply** to recheck the retained image or images and validate the
complete edit. Changing a program, selection or relevant analysis during
review can invalidate the proposals. Run the review again in that case.
Undo restores the previous records in one step. Review compares the applied
values in the program. Comment drafts stay local. If the same field changes
during a transfer, reopen it to reconcile your text before applying.
Save the destination project to keep the changes.

One review supports up to 4,096 fields and 1 MiB of proposed values.
The current and proposed records must each fit within a 2 MiB undo
budget. The regular annotation limits still apply.
