- Restore the caller’s indirect fixture setting after Windows builds, including
  failed builds. Check optimized GCC callers against fixed and mutable callbacks.
- Follow verified single-inheritance chains on x86-64 ELF. Compare a virtual
  method with its parent slot on ELF and MSVC PE. Changed targets remain
  possible overrides, including when a thunk may explain the difference.
- Inspect separate stack lifetimes at reused x86-64 stack offsets. Jump
  directly to each definition and its last matching read in a basic block.
- Distinguish candidate x86-64 records, dense array runs and nested pointer
  loads. Inspect the supporting instructions without assigning a type.
- Review evidence-based names in the existing local rename dialog. Committing
  a suggestion uses the same verified identity, undo and replay as a manual edit.
- Read branchless x86-64 comparisons as Boolean or conditional assignments
  with explicit signedness and links to the original instructions.
- Follow a second verified straight-line ELF wrapper to a terminal import
  and read two- and four-byte unsigned exception call-site offsets. Older
  x86-64 ELF projects refresh flow-dependent results and preserve edits.
- Identify whole-function byte-copy and fill patterns as possible library
  routines. The evidence names the matching ABI and keeps user names intact.
- Inspect declaration hints for 16 named Kernel32 and User32 imports in both
  Imports views and through the Rust API, independent of analyst labels.
- Edit x86-64 PE and ELF signatures with a variadic fixed prefix or explicit
  volatile registers for integer and pointer inputs. Review storage before
  applying. Project replay verifies each register with the pinned engine.
  Older readers reject signatures that use these new argument modes.
- Bound instruction evidence to 64 rows during collection. Count explicit
  register lists in cached results and hide unsupported register choices
  for member functions.
- Close the headless worker session if a class table reply fails validation.
- Continue x86-64 analysis past the two-byte REP MOVSB and STOSB encodings.
  Refresh earlier x86-64 discovery that could have stopped there.
