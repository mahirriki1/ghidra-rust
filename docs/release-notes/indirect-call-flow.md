- Follow inferred indirect calls across basic blocks in x86-64 PE and ELF
  functions. All paths must agree on the register value and any read-only
  pointer slot. Conflicting paths and writable slots remain unresolved.
- Press **X** on an inferred call to inspect references to its candidate
  destination. Confirmed caller counts and slot reads stay separate.
- Recheck unresolved calls when creating or restoring a function. Older
  projects refresh affected graphs on demand and retain compatible discovery
  results and analyst edits.
