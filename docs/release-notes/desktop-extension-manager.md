- Search, filter, enable and remove local extensions under Search → Extensions.
  Inspect commands, source and permissions, pin commands in the palette and
  review recent activity. Existing `.grext` v1 searches remain data-only.
- Browse loaded string references and direct calls, search for byte patterns,
  inspect saved structures and prototypes, and preview symbols or comments
  from a selected Ghidra XML export. Partial analysis can omit references.
- Review proposed data labels by address and apply a selection as one
  undoable project edit. Existing labels and stale reviews are excluded.
- Run explicitly trusted Rust or optional Python analyzers through a
  versioned, bounded JSON interface. Review Notes requires an external
  interpreter. Tools run with the user's OS permissions and can access
  files and the network independently of the API.
