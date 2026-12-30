- Launch the analysis worker for a command-line binary while the native
  window opens. Project prompts and worker deadlines retain their usual behavior.
- Start preparing the initial listing during the first frame when a small
  graph is already ready. Larger graphs stay queued for normal processing.
- Reuse immutable function instructions and the listing index when leaving a
  displayed graph. Cached rows no longer need a second copy of the instructions.
- Redraw a fully cached function in the same frame when the previous panes
  were drawn quickly. Repeated keys and consecutive switches skip the extra pass.
- Reuse the selection range buffer when stepping through instructions and
  apply highlights directly to visible decompiler text.
- Check for a ready discovery result once more on short frames without
  input. The next batch can start while the frame renders. Foreground
  requests, program listing turns and cache limits still take priority.
- Group intermediate discovery progress for quick functions so completed
  batches spend less time behind progress messages. Slower walks still
  report progress and each batch publishes exact final counts.
- Release the worker's original image builder after engine initialization.
  The scan snapshot and engine loader still retain separate copies.
- Stream retained input bytes through SHA-256 verification when saving a
  project or checking an annotation export. Embedded saves write the existing
  SQLite record in bounded chunks and discard the temporary file on failure.
  New projects embedding at least 8 MiB use larger database pages to reduce
  I/O while keeping the cache budget and full synchronization.
- Release serialized metadata and annotation buffers earlier on project open.
  Windows also buffers the copy into the private project snapshot.
- Compare two local desktop builds on Windows or Linux with the same generated
  inputs, optional 32 MiB data, and separate process-tree memory sampling.
- Profile worker reply waits, drawing, buffer swaps and scheduling during
  analysis on native Windows and Linux with the opt-in desktop profiler.
  Select `--application-only` for launch and UI timings without renderer
  tracing. The resource runner also estimates CPU use for a stable worker
  tree during the scripted frame sequence when enough samples are available.
- Measure worker startup without a display using the same production client
  for two trusted builds. The profiler checks all three analysis replies.
- Check instruction addresses and bytes against local Ghidra 12.2 before
  comparing headless timings for two or eight generated x86-64 functions
  or up to eight entries in a trusted local input. These checks exclude
  full automatic analysis and desktop rendering.
- Reject rooted, drive-relative and parent paths in differential benchmark
  manifests on both Windows and Linux.
