- Keep the stopped PC visible in the Decompiler and the Function Graph while
  you select other code. The Decompiler fills and marks each line whose
  engine mapping contains the PC; an instruction the engine does not map
  marks no line. The Function Graph fills and marks the PC's instruction row,
  and shows it as a green bar when zoomed out.
- Show breakpoints in the Decompiler gutter, on the lines the engine maps
  their instructions to, and in the Function Graph's instruction rows, with
  the same set, pending and failed marks as the Listing. Debuggable binaries
  reserve the Decompiler gutter and a margin in graph rows, so code does not
  shift when a session starts or ends. The Decompiler gutter stays in view
  when long lines scroll sideways.
- Keep a breakpoint visible on the stopped row: the PC arrow now sits inside
  the breakpoint mark instead of covering it, in the Listing, Decompiler and
  Function Graph.
- Mark the call of the caller frame selected in the Stack tab with a hollow
  arrow in the Listing.
