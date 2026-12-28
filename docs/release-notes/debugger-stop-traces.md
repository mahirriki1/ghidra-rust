- Record visible debugger stops on Linux and Windows x64. Choose up to four
  memory ranges and a stop limit before recording. Capture starts at the
  current pause and ends on request, at a limit or when the session ends.
- Browse a read-only timeline and compare registers, memory, stack frames
  and modules with a previous stop, a pinned stop or another recording of
  the same executable. Browsing cannot rewind a live process.
- Refresh the debugger toolbar on pause and exit. With **Follow RIP** on,
  the listing selects the verified instruction without another mouse click,
  even when the live inspector is collapsed.
- Accept whitespace around pasted debugger addresses. Reject overlong input
  before recording, viewing or editing memory at a truncated address.
- Show the stop list when opening the timeline and restore the previous
  inspector layout on return to the live session.
- Verify recorded instruction bytes against the open executable, inspect
  sampled instruction, block and function counts, and follow a matching stop
  into the listing or graph. Branch counts cover verified single-instruction
  steps along graph edges. Activity between pauses remains unknown.
- Export an optionally compressed SQLite `.grtrace` file and reopen it offline
  without launching a target. Export requires a new filename. Traces can
  contain private data, are unencrypted and cannot authenticate execution.
- Wait for Windows to finish shutting down a launched process before offering
  relaunch after a normal exit. Include the Windows instruction decoder's
  version-specific license in the desktop and distribution notices.
