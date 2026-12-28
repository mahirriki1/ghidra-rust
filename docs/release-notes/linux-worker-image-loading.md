- Native Linux analysis workers load the same processor descriptions from
  a faster compression format when opening executables and reopening projects.
  The change adds about 2 MiB to each executable and uses temporary memory
  per worker. Measured desktop startup times varied across runs. Windows
  workers continue to use the original embedded files.
