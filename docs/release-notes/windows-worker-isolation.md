- Open and compare Windows x64 debugger traces in a separate AppContainer.
  The desktop checks returned stops and rejects incomplete replies. If
  Windows prevents isolated startup, the trace stays closed.
- Run Windows x64 desktop and headless analysis, including optional debug
  peers, in separate AppContainers without network capabilities. Each worker
  reads the selected image and companion through read-only handles.
  Startup requires local temporary space for a verified executable copy and
  permission to create a profile. Analysis stops if isolation fails.
- Allow asynchronous cleanup to finish at normal host exit. Forced shutdown
  or a timeout can leave temporary files or profiles. Continue to use trusted
  files.
- Open Windows x64 projects and recovery copies with a disposable SQLite
  reader. Returned records are checked in the host. Opening needs extra
  temporary disk space. Project saves and direct Rust `load` calls still
  use SQLite in process.
- Check Windows x64 index directories and decompress saved results in a
  disposable reader. A search shares one reader across pages. Opening an
  indexed function may take longer because it starts a reader. The host
  still validates the returned data and manages index files.
- Keep optional Windows x64 debug diagnostics on the existing stderr pipe.
  Isolated workers no longer write profiling traces into a host directory.
- Let a new optional debug render start once the preceding peer exits,
  while Windows removes that peer's temporary profile. This keeps profile
  deletion from spending the next request's setup budget. Busy systems can
  still report a setup timeout and show inferred names.
- Stop admitting optional debug peers when the previous peer's exit cannot
  be confirmed. Later optional renders keep the baseline with a shutdown
  warning and explicit shutdown reports the failure.
