- Press T on a verified decompiler variable or parameter to apply a project
  type of the same storage size. A pointer to a structure can reveal named
  field accesses in the function. Parameter changes stay local to that function.
- Set a memory type directly from a mapped global name in the decompiler,
  or at a data address in the Program Listing or Hex / Memory Map.
  Expand structures and arrays in the Listing and inspect scalar previews.
  Type assignments leave the input bytes unchanged.
- Review and clear assignments under Project in the Data Type Manager. Undo
  and redo cover assignments and definition edits. A stale variable remains
  removable even when the decompiler can no longer verify its storage.
- Click anywhere on a decompiler name to select it. Refreshing the code
  clears expired targets without switching the shortcut to an older Hex
  selection.
- When a replacement worker opens the same image with different debug
  information, project saves discard outdated pseudocode and keep type
  assignments for the next analysis.
- Save assignments in version 8 projects. Older releases may reject them.
  JSON annotation exports omit project types. Conflicting global symbols
  and unsupported layouts can produce decompiler warnings.
- Query saved typed objects in headless listing and data results, including
  their base address, size and type name. Data queries retain separate
  evidence such as detected strings. Check the optional `type_warnings`
  field of `info` for memory types the decompiler could not apply.
