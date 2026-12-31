- Save or switch programs immediately after undoing a function rename.
  The restored name survives a project reopen even when the analysis worker
  has not finished refreshing the decompiler.
- Recheck recorded stops against the current listing after an edit. Coverage
  drops outdated counts and navigation targets, including when a resized
  function keeps the same entry address.
- Import unnamed C function parameters as callbacks. For example, given
  `typedef int Word;`, the parameter in `void visit(int (Word));` now has
  the same pointer type as `int (*)(Word)`. The importer treats `int ()`
  in a parameter list as a callback that takes no arguments.
- Open programs on Linux with RISC-V support enabled. The worker now
  finds the RISC-V language definitions stored in a subdirectory.
