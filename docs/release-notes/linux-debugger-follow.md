- Keep the listing, graph and decompiler accessible while debugging with
  a session toolbar and a resizable lower panel. Collapse the panel while
  stepping, or switch between inspection tabs and program output. Choose
  **Use open file** to fill the launch path before starting a trusted program.
- On Linux x86-64, follow verified stops in the open ELF’s listing,
  control-flow graph and mapped pseudocode. Runtime file offsets handle
  PIE and ASLR. Modified code, unrelated files and ambiguous addresses
  do not create static instruction links.
- Toggle **Follow RIP** to keep browsing independently. Review the
  last 16 verified stops and graph block stop counts. Counts include only
  observed stops.
- Relaunch a local program with its symbol and main-executable address
  breakpoints rebound to the new mappings. This requires an unchanged
  executable and unique mappings. Attached processes are excluded.
