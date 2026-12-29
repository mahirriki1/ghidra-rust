- Preview and define ASCII, Latin-1, UTF-8, UTF-16 and UTF-32 strings.
  Fixed lengths preserve embedded zeros. Terminated scans require a
  complete zero code unit and leave following bytes untouched.
- Define 16-, 32- or 64-bit absolute pointers and tables in either byte
  order. Follow mapped targets and navigate back to the originating slots.
  Null and unmapped values stay visible without creating links.
- Create multidimensional arrays of built-ins and project types with
  exact size checks. Keep cleared ranges undefined across analysis and
  reopen, or release them with Allow automatic analysis.
- Undo and redo listing, type, signature, local-name and annotation edits
  in project order. Use Ctrl+Y or Ctrl+Shift+Z to redo. History is bounded
  and ends when the project closes.
- Refresh affected references in the background while retaining independent
  cached views. This partial pass examines at most 128 known functions.
  Cancel it without reverting the edit, or run full discovery for coverage.
- Read explicit formats and pointer references from saved projects in the
  console. Enable API v2 with --listing-edits to preview, edit, undo and
  redo in memory. Only save_project writes to the host-selected destination.
- Combine listing edits, extended signatures and imported type metadata
  in a version 9 project. When the console host enables both editing
  options, reviewed debug imports join the listing undo history.
