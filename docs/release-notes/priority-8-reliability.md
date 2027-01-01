- Stop waiting when the analysis response reader disappears. The desktop
  and API retry a debug-enabled Open once after worker exit or timeout.
  Rejected replies and lost readers leave debug settings unchanged.
- Keep inferred pseudocode when the optional renderer loses its result.
  Stop waiting for stalled graph and pseudocode preparation and discard
  late results from abandoned work.
- Cancel a pending worker start while the previous worker closes. New
  launches still require confirmed cleanup.
- Stop autosave for the affected program if its file job ends unexpectedly.
  Keep edits in memory and let the user create a fresh recovery copy.
- Verify Windows worker job limits at startup and reduce the environment
  passed to each worker. Workers still have filesystem and network access.
