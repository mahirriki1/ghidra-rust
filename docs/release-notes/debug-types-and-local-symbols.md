- Review embedded DWARF and companion types in Data Type Manager. Import
  selected structures, classes, unions and enums with their dependencies,
  field offsets and source history. Fixed callback fields preserve their
  return and parameter types. Conflicts default to a new name.
- Check notices for inferred alignments and incomplete declarations.
  Dynamic layouts, virtual bases and unsupported field encodings can leave
  opaque types. Imports preserve existing signatures and assignments.
- Choose a local PDB for a PE image under Analysis. The worker checks the
  CodeView GUID and age before using names, eligible function prototypes
  and type records. Rejection messages distinguish identity mismatches,
  incompatible architectures and invalid stream headers. The loader never
  follows embedded filenames or downloads symbols.
- Review partial PDB results when some streams are missing or damaged.
  Reselect the PDB after reopening a project. Copied definitions and source
  history remain available without it.
- Use Darwin LP64 type layouts and System V signature storage on x86-64
  Mach-O. The dSYM reader verifies the UUID and baseline CPU subtype,
  rejecting duplicate UUID commands and overlapping universal slices.
- Inspect debug sources and page through type previews with headless API
  v1. Enable API v2 with `--allow-debug-type-imports` to apply a completed
  review using a single-use token.
- Optionally preprocess selected C headers using explicit includes,
  target-specific conditions and bounded macros. Only the selected files
  and pasted text are used. Unsupported directives block the batch.
- Import additional Windows SDK subset layouts for files, processes,
  memory, debug events, x86, x64 and ARM64 register contexts, WOW64,
  PE headers, import tables, resources, TLS and CLR headers from the
  independent 1.1.0 collection.
