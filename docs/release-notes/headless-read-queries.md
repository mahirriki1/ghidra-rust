- Ask a headless session what it supports with `hello`: the API version
  range, every command kind, and the reply, page, read, listing and search
  limits.
- Page through functions by address and through a merged symbol table of
  functions, labels, exports and verified import stubs and slots, with raw
  and display-only demangled names.
- Query call, read, write and address-taking references to or from an
  address over committed discovery evidence. `hello`, `functions` and
  `xrefs` keep answering from retained controller state after the worker
  stops or the session is cancelled.
- Continue `symbols`, `xrefs`, `search_memory` and `search_text` results
  with opaque continuations bound to the session, the query and its current
  result. A continuation from another session, query, address, direction,
  earlier search run or earlier committed discovery evidence fails instead
  of mixing results, and the page size may change between pages. Each
  `discover` call that publishes a discovery snapshot, even after
  completion, invalidates reference continuations. `functions` pages by start address, `listing` by position,
  and `data` does not page.
- Search mapped bytes with hex (masked), ASCII or UTF-16LE patterns, and
  search names, imports, exports, labels, comments and scanned strings,
  using the same bounded matchers as the desktop.
- Read Program-listing rows for a range of up to 64 KiB and the candidate
  data item, section, function and reference counts at an address.
- Listing continuations keep the requested range: every page reports the
  same exclusive end, rows start inside the range, and positions advance in
  address and section, function, body order. Each page resolves instruction
  bodies with the function views it loads, so where function views overlap,
  an instruction's owning function may differ at a page boundary and joined
  pages need not match one larger page.
- Function rows and string evidence report whether they are `saved` (from a
  reopened project) or `computed` in this session. Names replayed from a
  project stay `saved` for the session, while functions discovery adds are
  `computed`. A function label preserved by a project whose saved analysis
  had to be rebuilt (for example after an engine change) is also `saved`,
  while the rebuilt inventory's other rows are `computed`.
- Text-search hits name the matched field that their range and snippet
  describe, and report origin as `computed` or `saved`.
- The desktop and headless now reject worker symbol-name tables with rows
  outside executable, file-backed, aligned code.
- Every query reply holds at most 1,024 records. Request and reply lines are
  described by the published JSON Schema `docs/headless-v1.schema.json`.
  Request integers must be plain decimal digits: the server rejects `1.0` or
  `1e0` with `invalid_request`, although JSON Schema validation accepts
  them as the number 1.
- The headless API stays read-only in version 1: listing rows only show
  functions whose views the page loads, and `data` reports candidate evidence
  without defining or typing data. Annotation edits are planned for a later
  API version.
