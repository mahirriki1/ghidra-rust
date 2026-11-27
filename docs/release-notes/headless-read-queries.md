- Ask a headless session what it supports with `hello`: the API version
  range, every command kind, and the reply, page, read, listing and search
  limits.
- Page through functions by address and through a merged symbol table of
  functions, labels, exports and verified import stubs and slots, with raw
  and display-only demangled names.
- Query call, read, write and address-taking references to or from an
  address over committed discovery evidence; a revision makes stale pages
  fail instead of mixing results.
- Search mapped bytes with hex (masked), ASCII or UTF-16LE patterns, and
  search names, imports, exports, labels, comments and scanned strings,
  using the same bounded matchers as the desktop.
- Read Program-listing rows for a range of up to 64 KiB and the candidate
  data item, section, function and reference counts at an address.
- Every query reply holds at most 1,024 records. Request and reply lines are
  described by the published JSON Schema `docs/headless-v1.schema.json`.
- The headless API stays read-only in version 1: listing rows only show
  functions whose views the page loads, and `data` reports candidate evidence
  without defining or typing data. Annotation edits are planned for a later
  API version.
