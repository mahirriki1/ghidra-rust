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
  files. Project databases are still read in the host.
