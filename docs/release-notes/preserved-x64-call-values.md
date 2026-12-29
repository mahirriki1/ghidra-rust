- Recover a value loaded into RAX before a direct x86-64 call when the
  worker can verify that every path through a small helper preserves it.
  This also works when applying a custom type to a caller's local variable.
- Keep explicit return types and normal calling-convention analysis when
  a helper writes any part of RAX or its effects are uncertain.
- Refresh older x86-64 pseudocode and instruction links on demand while
  retaining compatible function graphs, discovery results and type edits.
- Restore saved function labels before regenerating callers so the listing
  and pseudocode agree on the names of called functions.
