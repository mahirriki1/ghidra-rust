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

## Importing from Ghidra

1. In Ghidra 12.2, open the program and export **XML**. Include comments,
   bookmarks and symbols. Include functions to bring over their regular
   comments. Limit the selection or omit large unrelated tables if needed.
2. Open the corresponding binary or project in ghidra-rust. Verify the
   image base and addresses yourself. Ghidra XML cannot establish binary
   identity. The importer reads absolute hexadecimal addresses, including
   the ordinary `ram:` prefix. There is no automatic rebase.
3. Choose **File → Import Ghidra XML…**. Review the source name, image
   base, destination and proposed fields. Canceling leaves the program
   unchanged.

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
unsupported declarations. It never follows paths in the XML. Native
Ghidra project databases, packed programs, memory contents, analysis
results, data types, prototypes and local names are outside this import.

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

Choose **File → Import Ghidra XML…** in ghidra-rust and open this file.
The importer checks the declared digest and processor against the open
program. A matching declaration does not authenticate the file. Check
the image base and destinations before accepting any changes. Tags
require an existing function entry. Each colored address counts as one
field. RGB colors become address colors, with no inferred function
ranges or transparency. Overlay and non-default address spaces are
skipped. Export smaller selections if a review would exceed its limits.
The desktop does not load Ghidra or require Java.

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
