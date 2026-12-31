- Search desktop commands with Ctrl+Shift+P, navigate the results with the
  arrow keys and press Enter to run an available action. Switch directly
  to another open program or apply a saved layout by name. Configure shortcuts
  in View and see the current bindings in Help, the palette and menus.
- Open individual listing drafts from Edit, the command palette or a
  custom shortcut. A selected Hex span sets the draft bounds. Follow
  a defined pointer from any byte of its slot when its target is mapped.
- Escape dismisses the initial analysis prompt without launching scans.
  A backdrop click or held key leaves the prompt open.
- Drag a tree or function-list tab to move the sidebar. Drag the Decompiler
  title to either side or below the listing. Use Desktop layouts to move or
  hide panes, switch the tree order and save up to 12 named layouts. Drag
  splitters to resize. The classic dark arrangement remains the default.
  Preferences and extensions stay outside analyst projects. Shortcuts
  wait for settings to load. Conflicting settings saves from two desktop
  instances leave the earlier changes intact.
- Keep up to four binaries or projects open. Ctrl+PageUp and Ctrl+PageDown
  switch programs with separate history, annotations, undo, redo and cached results.
  Ctrl+W closes the current program. Quitting reviews each dirty program.
  Switching interrupts unfinished analysis and searches. The next program's
  worker waits for confirmed shutdown of the old worker and optional debug
  peer, including when navigation restarts analysis in the same tab.
  Drop up to four files together to open the first and choose when to open
  the others.
- Review unexported debugger recordings when closing a program or quitting.
  A new stop after an export requires another export. Closing the final
  tab also releases that tab's timeline, launch settings and static mapping.
- Keep ordinary discovery active through an asynchronous worker restart
  during navigation or recovery. Dispatch waits for the original file
  identity and image to be verified. A restart preserves the retry budget.
  A short idle frame can publish one ready batch before presentation. The
  desktop checks the active run, selection and revision again before use.
- Pick up a ready command-line binary reply when the renderer starts.
  The first frame can also start preparing a small graph for that same
  program. Other replies keep their original order and time of arrival.
  Discovery groups intermediate progress updates and keeps exact final counts.
  A complete cached function can redraw in the same frame without
  repeating the navigation action. Switching tabs retires that redraw.
- Pin up to eight functions per program in the decompiler. Revisiting a pin
  follows its entry through normal navigation and can recompute evicted data.
  Decompiler evidence and expansion commands use the header controls.
  Changing how a constant is displayed can be undone and redone in its tab.
- Check open inputs and their aliases across tabs before publishing projects,
  annotations, type libraries, desktop preferences or trace exports. Coverage verification
  and active debugging must finish before leaving their program.
- Install reviewed JSON search extensions with Search → Search extensions.
  API v1 adds named memory and loaded-text searches to the command palette.
  It has no executable callbacks, startup hooks or project mutation commands.
  A local JSON Schema describes the versioned manifest for editor validation.
  The check-extension example validates a package offline and can print one
  selected command as a read-only headless v1 search request.
- Compare open programs at equal file offsets or by unique inventory names.
  Filter names by changed entry bytes, moved addresses or names present
  on only one side.
  Byte counts include the full verified images. The table shows at most
  4,096 ranges. Entry prefixes cover at most 16 bytes and do not establish
  function equivalence. Compare stripped or renamed builds by unique,
  full 16-byte entry prefixes on the same architecture and filter to moved
  candidates. Navigate filtered rows with arrows, page keys, Home and End.
  Use Enter to open the left side or Shift+Enter to open the right side.
  Navigation requires a genuine mapped destination.
- Compare file-backed contents of uniquely named sections even after a linker
  changes their position. See changes to addresses, file offsets, virtual sizes
  and executable flags separately. Ambiguous names and zero-fill are excluded.
- Compare import and export declarations by exact name, version and
  declared import owner. Ordinal-only records pair by ordinal. See changed
  attributes separately from moved locations and follow verified code or
  data addresses. Partial tables and ambiguous pairs are excluded.
- Compare two open functions by observed instruction offsets from their
  entries, including code beyond the entry previews. Each side is limited
  to 4,096 instructions from a current worker graph. The comparison checks
  their bytes against the retained file and can select a differing instruction.
- Inspect experimental little-endian RV32 ILP32D and RV64 LP64D ELF images
  with the RVC flag. The worker selects a separate decoder for each width and
  checks 16-bit and 32-bit instruction spans. RV32 sections cannot wrap past
  the 32-bit address limit. Other RISC-V ABIs, type or signature editing and
  DWARF recovery remain unsupported on these targets.
- The opt-in fixture-replay example records a fixed local Windows x64
  arithmetic routine and checks its 13 modeled transitions against a complete
  stepped trace. Inspect a specific loop iteration with `replay --at`. A
  second authorized installation can use `rerun --save` to return a fresh
  matching recording through an offline transfer. The example has no network
  transport. Normal debugger timelines remain sampled histories without
  process rewind.
- Developer captures now require a fresh screenshot path. The desktop
  checks open inputs, waits for the worker to exit and reports write
  failures through the process exit status. A stale capture cannot close
  another program or discard newly edited annotations. Empty optional
  capture flags are ignored. Conflicting checks, invalid numeric options
  and missing required project paths fail before starting the window.
