- Open and compare Windows x64 debugger traces in a separate AppContainer.
  The desktop checks returned stops and rejects incomplete replies. If
  Windows prevents isolated startup, the trace stays closed.
- Continue to use trusted files. Windows analysis workers still have
  filesystem and network access, and the desktop still reads project databases.
