- Discovery follows known register values across basic blocks on x86, x86-64
  and AArch64. Conflicting paths and changing loop values lose their inferred
  references. Partial graphs retain block-local results.
- Nested switches can expose calls in inner cases. Stripped x86-64 ELF tail
  destinations can reuse a caller's switch analysis when a separate unwind
  range corroborates the entry.
- Short x86-64 ELF wrappers ending at selected terminal imports can now end
  a block. This includes supported indirect calls through read-only import
  slots in binaries built with `-fno-plt`. Hover the no-return marker to
  inspect the terminal import or slot.
- The graph labels supported x86-64 ELF exception transfers with E and
  discovery follows calls in local handlers. The Decompiler warns when
  pseudocode may omit a handler. Catch filters and cross-frame unwinding
  remain outside this coverage.
- Demangled C++ and Rust names retain ELF version and import-stub suffixes.
  Raw names remain available for identifying a symbol.
- Reopening an older project discards incompatible graphs, pseudocode and
  discovery results while preserving annotations and data types.
