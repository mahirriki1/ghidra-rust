- On Windows, a binary opened from the command line can start preparing
  the first listing while the window is being created. Projects and large
  inventories keep their normal handoff and validation.
- Native Windows workers can use verified, repacked processor descriptions
  in temporary files. If the files cannot be prepared or verified, workers
  use the original embedded descriptions.
- The worker can keep a compact immutable snapshot of large, mostly
  zero-filled files. Some operations still need a full temporary copy, and
  the decompiler keeps its own image.
- Byte searches use literal positions to locate candidates and preserve
  overlapping hits, wildcard masks, case handling and scan limits. An idle
  desktop can accept ready search pages between drawing the panes.
- Function filtering reuses completed matches as a query narrows. The
  function and reference lists use the validated order of their entries
  when available.
- A reservation that cannot fit alongside pinned views leaves other
  reusable results in the cache. Successful reservations can evict one
  component of a result while keeping the other.
- The worker accounts for mapping addresses, semantic data and rename
  strings before caching pseudocode. Results that exceed the retention
  limit can still be displayed.
- The desktop performance tools now compare sparse and dense mapped data,
  separate Windows desktop and worker memory samples and check individual
  search, indexing, cache and worker transfer workloads.
