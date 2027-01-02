# Desktop workspaces

## Commands and shortcuts

**View → Command palette…** (`Ctrl+Shift+P`) searches desktop actions,
other open programs, saved layouts and enabled
[extensions](desktop-extensions.md). Pinned commands appear first among available matches. Type words from the
group, command or shortcut in any order. Use Up and Down to move among
available actions, Enter to run one and Escape to close. Unavailable actions
are listed last. Hover to see why. Availability is checked again on dispatch.

**View → Configure shortcuts…** lets you search actions, click a binding and
press a new key combination. Escape cancels capture. **Clear** removes a
binding. **Reset** restores the selected action's default. Clear a conflicting
binding before moving a key to another command. **Restore defaults** resets
the whole draft. Use **Apply** to keep changes or **Cancel** to abandon them.
`F1`, menu hints and the palette show the active keyboard settings.

**Edit → Listing actions** opens the same review dialog as a listing
context menu. Search for `disassemble`, `define pointer`, `create function`
or other listing commands in the palette. Each can have its own shortcut.
Choosing one opens a draft. Review its span and any byte preview before
confirming. A focused Hex span takes precedence over the listing cursor.
Function edits require an exact entry or an observed instruction owner.

**Navigation → Follow pointer** follows the selected slot in a defined
pointer table, including when Hex selects a byte inside that slot. Null
and unmapped values cannot be followed. A right-click menu keeps the row
that was clicked. These commands have no default key assignments.

Undo (`Ctrl+Z`) and Redo (`Ctrl+Y` or `Ctrl+Shift+Z`) act on the current
program's edit history. Rebinding or clearing Redo frees both of its default
keys. Restoring it requires both to be available. The type manager follows
the same settings for its own eligible steps. A listing edit dialog or
pending listing change blocks workspace navigation.

Function renames, including Undo and Redo, update the project's function list
immediately. You can save or switch programs while the worker refreshes the
pseudocode.

Text editors keep their own shortcuts. Desktop commands ignore repeating
key presses and yield to dialogs, open popups and file jobs. Listing
movement, debugger stepping and other local controls stay with their views.
Reserved keys include editing and navigation controls, AltGr combinations,
debugger function keys and OS window controls. Search extensions do not
change key bindings.

## Pane arrangement

The first launch uses the classic dark layout with trees and functions on
the left, a central listing and analysis tabs, and a full-height decompiler
on the right. Drag the splitters to resize. Drag a tree or function-list tab,
the **Decompiler** title or any central tab to **Dock left**, **Dock right**,
**Dock above**, **Dock below** or **Detach**. A highlighted area shows
the destination. Escape or release outside a target to cancel. A regular
click selects a tab.

**View → Desktop layouts…** opens with the current arrangement. Choose an
edge or a detached window for each group. Choose **Group** for Trees to
bring them back above or below the function list. Use **Group** for Analysis
tabs to put them alongside Listing and Graph. The sidebar and decompiler
can also be hidden. Detached panels have their own docking controls. Closing
a detached window brings its group back into the main window.

The **Annotations** row chooses where the editor opens. Its default
**Window** floats inside the desktop. Choose an edge or **Detach** to
keep notes beside other views. Use **View → Annotations** or an edit
command to open it. **Hide** keeps the placement. Drag the docked title
to **Window** to restore the original editor. Moving the panel keeps the
current draft at the same address.

- **Apply and save** remembers the active arrangement, including divider
  positions as fractions of the available area. Dragging alone changes the
  live layout. Reopen this dialog and apply it to remember the new sizes.
- Enter a name and use **Add preset** or **Update preset** to keep a named
  layout. Select a preset to load it into the draft. Up to 12 presets of
  1–40 characters are available. Names cannot include control characters,
  line separators or text direction overrides. Changes, including removal, take effect
  on **Apply and save**.
- **View → Restore classic layout** resets active placement and preserves
  the named presets. Panel minimums can constrain sizes on small windows.
- In the palette, type `layout` and part of a saved preset's name. Run
  **Apply layout** to make it the active arrangement across all programs.

**Individual panels** lets you place Listing, Function Graph, Strings,
FindCrypt, Decode, Hex, References and Search independently. For example,
move Function Graph below Listing to keep both visible. A separate
Program Listing loads visible rows even with focus elsewhere. Drag the tab to
**Group** or use its layout controls to return it to the original group.
The Search panel is visible while results exist. [Decode and FindCrypt](desktop-extensions.md)
open on demand. A saved individual dock or stack placement restores its
enabled tool. Disabling or removing a tool hides that tab and retains its
layout slot and other stack members. If the original panel is hidden,
**Join** names a visible member of the stack. Reopen the tool after
enabling it to use the saved position. Each window follows the
active program and selection. The desktop saves the dock edge or detached
state. The operating system controls detached window placement.

To stack panels, dock a tab on an edge and drag another tab onto its
header. Release when **Join** appears. For a detached window, use
**Individual panels → Arrange** to join its existing tab. This menu also
moves tabs earlier or later in the strip. Moving the original panel moves
the whole stack. Moving a member separates that tab. **Group** on the
original panel returns all members to their default groups. Save a named
preset to reuse the order and membership.

## Appearance and navigation

**View → Appearance…** sets the desktop scale (75–200%) and seven syntax
colors. Select Carbon, Ocean or High contrast, or use the swatches and
six-digit RGB fields. Check the live syntax preview, enter a theme name
and choose **Add theme** to keep a palette. You can update or remove up
to eight saved palettes. Switching palettes keeps scale, breadcrumb and
preview settings. **Restore defaults** resets the draft and keeps saved
palettes. **Apply and save** commits all changes for this desktop, including
theme additions and removals. **Cancel** discards them. Semantic highlights
and symbol-use underlines remain visible.

Function rows and call targets preview short excerpts from resident results.
Reference rows show the exact source instruction when available. Hovering
over a verified variable in pseudocode shows its line and up to three
other lines from a bounded scan of matching symbol uses. These previews
do not run analysis. Saved results retain a provenance label. Disable
expanded previews in Appearance to keep the shorter tooltips.

The toolbar shows a breadcrumb trail when space permits. Select the
section to open its first byte in Hex, the function to revisit its entry,
or the address to open **Navigation history…**. The history dialog also
opens from the navigation menu. It searches up to 256 recorded destinations
by address, view or symbol and distinguishes code, listing rows and Hex
spans. In the filter, press Up or Down to choose a row and Enter to
visit it. A single match also opens directly with Enter. Selecting an
earlier row keeps the forward entries available. The Hex breadcrumb follows
the current page or selected span. Turn off breadcrumbs in Appearance to
hide the trail.

For opt-in recovery copies and reopening a copy without replacing your
primary project, see [Autosave and recovery](analyst-workflow.md#autosave-and-recovery).

## Open and switch programs

Open a binary (`Ctrl+O`), open a project (`Ctrl+Shift+O`), or drop a file.
When another program is open, its tab stays available. You can have up to
four programs open at once. Switch via the program row or
`Ctrl+PageUp` / `Ctrl+PageDown`. For a direct switch, search for
`switch` and a filename in the palette. Numbers disambiguate equal filenames.
A star marks a tab with unsaved changes. When multiple programs are open,
the save prompt includes the tab number and file path. Tabs and save
prompts show escaped control characters in file names.

Drop up to four files together to open the first and list the remaining
choices above the tabs. Choose another file when ready. The desktop skips
duplicate paths in the group. **Clear pending** forgets unopened choices
without changing the files themselves. Save operations also protect the
pending files. Clear the list if one has moved or cannot be read.

Program selection, filters, navigation history, annotations, undo, redo, analysis
results, search state and decompiler pins belong to their tab. A failed or
canceled new open returns you to your previous work. To pin the current
function, choose **View → Pin decompiler tab**. A program can keep eight
pins. Activating one follows the exact function and restores a prior
instruction only if it still belongs to the recovered view. Pins can
survive result eviction because they retain only navigation addresses.
When the decompiler is visible, **View → Show decompiler evidence** and
**View → Expand all pseudocode** use the same controls as the pane header.
Changes to a constant's display share the tab's edit history and leave
the stored pseudocode and project revision unchanged.

Switching programs stops the previous analysis worker and cancels pending
searches and background analysis. Completed results stay in the tab.
The next worker starts only after the previous worker and optional
debug peer exit. This also applies to restarts in the same program. Waiting happens in the file job, so cached views remain
usable. If the desktop cannot confirm shutdown, save your work and restart
before opening another worker.
Revisiting a tab can start a fresh worker for a missing view. It verifies
the input before using its results. Rerun an interrupted search or restart
analysis as needed. Each tab has a [configurable function-result cache](large-analysis.md#resource-budgets).
At the default of 64 MiB per tab, four caches can account for 256 MiB.
Other desktop state, file buffers, background threads, the active worker,
optional debug-info, indexing and coverage workers consume additional
memory. Switching tabs cancels background indexing and preserves completed
pages for a later resume. A tab does not keep an idle
analysis worker solely to make switching faster.

When starting with a binary on the command line, the first frame can start
preparing a small entry graph if the matching reply is already available.
A worker restart, program switch, outstanding edit or quit review cancels
this early check. Other replies keep their original place and arrival time.

On a complete cache hit, a short frame can redraw the selected function
before showing the window. This uses the same navigation history and
instruction selection. The redraw is limited to the program that drew the
panes and is canceled when switching programs or restarting the worker.

Within one tab, navigating while a worker is busy can replace the worker.
An active discovery run retains its cursor and retry count across that restart.
It waits for the same open file and image to be verified. Cancellation, an
identity mismatch or a tab switch stops the run. An edit-specific reference
refresh belongs only to the worker and selection that started it.

On a short idle frame, the desktop can publish one ready discovery batch
before presenting the frame. The program listing still gets its turn to request
visible rows first. A program switch, input event, dialog, quit review or
listing refresh keeps discovery on its usual polling schedule. Fast discovery
batches group intermediate call progress updates. Each phase and the final
counts still reach the desktop.

Use **Analysis → Cancel analysis** to stop a pending worker start. The
file job can leave the wait for the previous worker as soon as you cancel.
Otherwise it waits up to 30 seconds for cleanup. Later launches still
require confirmed shutdown. If startup was already underway, the desktop
stops the late worker. Wait for a file operation, project restoration
or coverage verification to finish before switching programs. End a live debug session before switching
away from its program. Updates require a single program.

`Ctrl+S` saves the active project. `Ctrl+W` closes the active program. On
exit, every dirty program gets a save, discard or cancel decision. Cancel
keeps even the tabs you had elected to discard earlier in the same quit
attempt. A save that already finished stays on disk. Each program has
its own [debugger timeline](tracing.md). If a recording is unexported,
cancel the prompt to export it before closing the tab. Saving a project
does not export recordings. Saving also checks
other open inputs, their aliases, loaded project and annotation files,
and retained recording inputs. Type-library exports use these same checks.
Close an obsolete tab if its moved or
deleted files can no longer be protected.

## Compare programs

1. Open two binaries or projects and choose **Analysis → Compare programs…**.
   Pick the left and right program independently. Hover over each summary to
   see its SHA-256.
2. Choose **Compare**. The comparison reads the retained files in 64 KiB
   blocks and verifies both lengths and hashes against the analyzed images.
   It never follows a project source hint to find a file. Canceling a run or
   changing the underlying programs discards incomplete or stale results.
3. **File offsets** groups adjacent changes at matching offsets. Separate
   tail ranges show bytes present on one side only. Counts cover the entire
   pair, with up to 4,096 displayed ranges. Each side previews the first 16
   bytes of a range. Insertions can make many later offsets differ.
4. **Sections** compares complete file-backed contents by exact section
   name using SHA-256. The table separates content changes from changes
   in address, file offset, virtual size or executable status. Select
   **Differences only** to hide unchanged pairs. Hover over a digest for
   the full value. **Go to left** and **Go to right** open the corresponding
   section's first byte in Hex. The comparison skips raw padding beyond
   the loaded size and virtual zero-fill. It excludes blank, repeated,
   substituted, control-bearing and potentially clipped names (256 or
   more characters), and sections with no backed bytes. Overlapping file
   spans or over 2 MiB of section names per input disable this table.
5. **Function names** pairs exact, case-sensitive names in the two loaded
   inventories. Combine a name prefix with **Changed bytes**, **Moved**,
   **Left only** or **Right only**. A function can appear under both changed
   and moved. A duplicate on either side excludes that name.
   Common generated names, `entry`, `_start`, and names with control
   characters or directional overrides are omitted. Each entry
   preview stops at 16 bytes, a section boundary or the next known function,
   whichever comes first. The comparison uses the shorter shared prefix.
   “Moved” means the two entry addresses differ. Identical prefixes provide
   no evidence about later instructions, function boundaries or semantics.
   Missing names can reflect incomplete discovery. Saved analysis can supply
   names until recomputed. A truncated inventory, more than 32,768 functions
   or over 2 MiB of names on one side disables name comparison.
6. **Entry bytes** pairs matching 16-byte prefixes independently of names,
   so a stripped build can still be compared to a named build. Both
   architectures must match. Each prefix must occur at exactly one known
   entry per side. Repeated prefixes, single-byte fills and windows clipped
   by a section boundary or the next entry are excluded. The same inventory
   limits apply as for name comparison. Use **Moved only** to narrow the
   table to pairs at different addresses. These are candidates for inspection.
   Different functions can start with identical instructions.
7. **Open functions** compares the two functions currently displayed, even
   when they have different names or addresses. Open one function per program
   before starting the comparison. The architectures must agree. Refresh
   saved results first. Each side can contain up to 4,096 recovered
   instructions. The comparison checks every instruction's bytes against
   the retained file and pairs observed starts by signed offset from each
   entry. It counts equal encodings and lists differing or one-sided starts.
   A shifted block, changed relocation or incomplete walk can produce
   differences. No unobserved instructions are inferred. Changing either
   displayed graph invalidates this table.
8. **Imports** and **Exports** compare the two worker declaration tables.
   Wait for both programs' Imports and Exports panes to load before comparing.
   A partial or unavailable table disables both views. Narrow the results by
   case-sensitive raw name prefix or **Differences only**.

   - Pairing uses the exact declared name and version. Imports must also
     agree on the declared library or lookup scope. An ordinal substitutes
     only for an absent name. Different versions or owners appear on separate
     rows. A duplicate key on either side excludes the entire key.
   - **Attributes** include the ordinal of a named declaration, normal or
     delay loading, weak imports, export target kinds and forwarder text.
     **Locations** compare the recorded stub and slot addresses, including
     additional import locations, or the export address. Relocation can
     change a location without changing the declaration's behavior.
   - Navigation uses the same verified destinations as the Symbol Tree.
     For imports, a primary stub takes precedence over a slot. Data stays
     data. A resolver entry goes to the resolver. Forwarders and unresolved
     declarations have no destination. No library is opened or resolved.
     A refreshed declaration table requires a new comparison.
9. **Structure** matches worker-computed function graphs of the same
   architecture. Open or refresh the functions you want in each program
   before comparing. This table uses the displayed graph and other results
   still in memory. It skips saved results, graphs with warnings and
   entries outside the inventory. Each side contributes at most 128 graphs,
   32,768 instructions, 65,536 edges and calls, and 2 MiB of instruction text.
   The file pass checks every instruction against the retained image.

   The matcher walks from the function entry in branch-role order. Block
   addresses and storage order may differ. Both graphs must agree on
   reachable control flow, call roles, mnemonics and operand forms. Numeric
   literals are normalized, so constants, branch destinations and call
   targets can change. Unresolved edges, ambiguous successors, disconnected
   blocks and very small functions are excluded. A structure must occur
   exactly once per side among **the graphs examined**. Other functions
   outside the comparison can have the same structure.

   Matching does not establish equivalent behavior. Filter by a name or
   address on either side, or select **Changed encodings**. Names help
   locate a candidate and play no part in matching. Select a pair and use
   **Review annotations from left → right** or the reverse direction to
   inspect individual addresses, values and instruction bytes. When an
   underlying result changes, compare again.
10. Select a result and choose **Go to left** or **Go to right**. Outside a
   focused control, move with Up, Down, Page Up, Page Down, Home and End.
   Press Enter to open the left side or Shift+Enter to open the right side.
   An unavailable destination stays disabled. Function
   entries open in Listing. Byte differences select the first byte in Hex
   only when its offset has exactly one navigable loaded address. Missing
   bytes, headers, unmapped gaps and ambiguous mappings do not create links.
   Instruction rows select an exact observed PC in Listing and update linked
   pseudocode when a mapping exists. Reopen the dialog to revisit a valid report.

Comparison leaves both images and annotations unchanged. Only an explicit
[annotation review](analyst-workflow.md#review-and-apply) can change the
destination program. Save the project to keep the accepted edits.

## Where settings live

The desktop stores shortcuts, layout presets, active placement, appearance and
installed search definitions together in a versioned JSON file. Version 1
settings keep their bindings and layouts and receive default colors. The
next explicit settings save writes version 2.

- Windows uses `%LOCALAPPDATA%\ghidra-rust\desktop.json`.
- Linux uses `$XDG_CONFIG_HOME/ghidra-rust/desktop.json` or
  `$HOME/.config/ghidra-rust/desktop.json` when no absolute XDG path is available.

The file is limited to 64 KiB. The desktop reads and writes it off the UI
thread. Configurable shortcuts wait for the startup read. A malformed,
unreadable or newer file leaves the session on defaults and disables
changes to those settings. Creating the first file never replaces an existing
one. Before replacing an existing file, each desktop instance takes a lock
and rechecks the contents. Linux locks the previous file. Windows creates
a temporary `desktop.json.lock` beside it and automatically removes that
marker on close. A file already at the marker path is left untouched and
prevents replacement. Restart after resolving a conflict. Project files
do not contain these preferences. Tab lists and pins are session-only.
Reopen your projects explicitly on the next launch.
