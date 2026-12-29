- Right-click listing rows or use Edit listing on selected Hex bytes to
  disassemble one instruction or a bounded range. The worker checks the whole
  selection, including file backing, alignment and instruction boundaries.
- Define scalars and arrays, apply project types and clear whole code or data
  units. Cleared executable bytes stay undefined during later analysis.
  Labels, comments and the original file remain intact.
- Create and remove functions from the listing or function inventory. Edit
  body ranges, including disconnected code, without moving the entry.
  Removed entries stay out of discovery while incoming calls remain visible.
- Use Ctrl+Z to undo listing edits. Refresh respects edited boundaries in
  graphs and pseudocode. Run discovery again to rebuild references after
  changing the listing.
- Save manual definitions in version 9 projects. Desktop and headless workers
  re-decode them on reopen. Versions 1–8 remain readable and JSON exports
  continue to contain annotations only. A project with an unsupported
  version 9 extension reports its name and stays closed to prevent data loss.
- Disassembly is limited to 64 KiB and 2,048 instructions per edit. Projects
  retain up to 8,192 manual instructions within a 48 KiB listing record.
  A path cut by a body boundary may end in an artificial halt in pseudocode.
