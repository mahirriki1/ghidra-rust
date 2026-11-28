- Ask a headless session what it supports with `hello`: the API version
  range, every command kind, and the reply, page, read, listing and search
  limits.
- Page through functions by address and through a merged symbol table of
  functions, labels, exports and verified import stubs and slots, with raw
  and display-only demangled names.
- Query call, read, write and address-taking references to or from an
  address over committed discovery evidence.
- Continue symbol, reference and search results with opaque continuations
  bound to the session, the query and its current result. A continuation from
  another session, query, address, direction or earlier search run fails
  instead of mixing results, and the page size may change between pages.
- Search mapped bytes with hex (masked), ASCII or UTF-16LE patterns, and
  search names, imports, exports, labels, comments and scanned strings,
  using the same bounded matchers as the desktop.
- Read Program-listing rows for a range of up to 64 KiB and the candidate
  data item, section, function and reference counts at an address.
- Listing continuations keep the requested range: following `next` returns
  exactly the rows of the original range, and every page reports its end.
- Function rows and string evidence report whether they are `saved` (from a
  reopened project) or `computed` in this session. Names replayed from a
  project stay `saved` for the session, while functions discovery adds are
  `computed`.
- Text-search hits name the matched field that their range and snippet
  describe, and report origin as `computed` or `saved`.
- The desktop and headless now reject worker symbol-name tables with rows
  outside executable, file-backed, aligned code.
- Every query reply holds at most 1,024 records. Request and reply lines are
  described by the published JSON Schema `docs/headless-v1.schema.json`.
- The headless API stays read-only in version 1: listing rows only show
  functions whose views the page loads, and `data` reports candidate evidence
  without defining or typing data. Annotation edits are planned for a later
  API version.
