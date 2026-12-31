# Analyst workflow

## Comments, bookmarks and colors

Use **View → Annotations** to browse or edit notes for the current program.
Select an instruction, function entry or mapped data address. The editor
shows the comment address separately if it differs from the selection.
You can keep a separate draft for each comment kind at that address.
**Apply comment** changes only the displayed kind. Apply drafts before
changing address. An empty comment clears that kind.

- **End of line** (`;`) follows the printed statement. If several
  instructions on one statement have end-of-line notes, they appear above
  it with their addresses so every note stays visible.
- **Pre** (`Shift+;`) appears above the statement.
- **Post** appears below it.
- **Plate** adds a heading before any pre comments.

Listing and Graph use compact previews. Hover an instruction in Listing
for more detail. The decompiler inserts display rows without rewriting
source, copied code or selection ranges. Double-click a comment to edit it.
An unmapped function entry can show a note above the declaration.
Other listing-only notes appear under **Comments without visible code**.

Clicking a pseudocode line picks an address anchored to its first printed
mapping. A mapped token takes precedence over other addresses on that line.
Clicks in whitespace can set the comment target without selecting machine
instructions. Blank lines and repeated-only mappings cannot borrow an old
selection. Navigation or a new instruction selection returns editing to
that address. Replacing the pseudocode invalidates the old line target.

Use **Bookmark** to assign a category and description at an address. The
address color overrides a function color on that instruction. Select a
known entry to assign a function color or up to 16 distinct comma-separated
tags. Choose **Apply markings**. Uncheck a bookmark or color, or clear
the tags, and apply again to remove it. A colored strip and a gold dot
mark rows. Hover and the annotation browser also identify markings in text.

Use the browser filter for an address, label, comment, bookmark category,
description or tag. Combine filters to restrict the results. Select an
address to revisit it or **Edit** to open its annotations. Program text
search includes all four comment kinds. Undo and redo belong to the
current program. Save a project or export annotations to keep applied edits.

### Limits and compatibility

An annotation can contain one bookmark. Each comment has a 64 KiB limit.
Bookmark descriptions use up to 1,024 bytes. Categories and individual
tags use up to 80 bytes each. Existing limits of 10,000 addresses and
8 MiB of serialized annotation JSON apply across the collection.
Function tags and colors retain their exact entry address. If a function
disappears from the inventory, its marks do not move to another function.
Versions 1–4 and the two historical uses of version 4 are described in
[Project formats](analysis.md#project-formats-and-saved-analysis).

## Autosave and recovery

Open **File → Autosave and recovery…**. Automatic copies are off by default.
Choose an interval for this open program and click **Apply**, or use
**Save copy now** for an immediate snapshot. Active and inactive programs
share one file job. A due copy waits for dialogs, file operations and
workspace changes. Applied edits trigger a copy. Moving around the listing
and refreshing analysis do not. Save the primary project separately.

Each copy uses the regular project format, binary fingerprint and protected
atomic save. It includes applied annotations, manual listing edits, types,
prototypes, selected listing address and debug settings. Analysis results,
the undo stack and uncommitted editor drafts are excluded. Check **Include
binary in recovery copy** to store the analyzed bytes locally. Otherwise
you must locate the matching binary on recovery. Keep the original binary
available for an external copy.

**Recover a copy…** starts in the recovery folder beside desktop settings.
Choose the project, then select the binary if prompted. Recovery opens an
unsaved program. Use **Save project as…** to choose a new destination.
The original program and any open projects remain protected.

Copies are retained on exit. The filename contains a prefix of the binary
SHA-256 and a creation timestamp. A program reuses one file during its
session. The desktop checks the last saved file identity, length and
modification time before replacing it. A changed destination stops autosave.
Review the files and **Create fresh copy** if needed. Move older files out
of the recovery folder before it reaches 64 entries. The desktop never
cleans up recovery files automatically.
