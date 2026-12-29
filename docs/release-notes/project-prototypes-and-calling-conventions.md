- Search built-ins and project types in the function signature editor. Copy
  a saved function definition into a draft and edit its parameters, return
  type and calling convention independently.
- Preview each argument and result in registers or on the stack. See split
  registers, indirect values, hidden result pointers and x86 stack cleanup
  before applying a change.
- Use float, double, enum, typedef, structure and union types in supported
  fixed prototypes. Choose System V or Microsoft x64 on x86-64 ELF, GCC
  register arguments on x86 ELF and Windows conventions on x86 PE. ARM64
  uses the platform ABI, including homogeneous floating-point aggregates.
- Refresh direct callers with the saved parameter and result types. Hover
  a call to see the declaration. Manual prototypes take priority over debug
  types. Pressing T on a parameter still edits only the local variable.
- Undo a committed prototype change or remove the override. Editing a
  referenced project type rechecks storage and invalidates saved callers.
  Remove dependent uses before deleting a definition.
- Save extended signatures in the independent `prototypes` record of
  version 9 projects. When no extension is needed, saves keep the older
  project format. Opening an unsupported extension fails explicitly to
  protect its contents.
- Export extended signatures in version 4 JSON annotations. Older projects
  and sidecars remain readable. Import a type-bound sidecar into a project
  with matching definitions.
- Unsupported cases include variadics, custom storage, extended precision,
  by-value bitfield or flexible records and some register-based x86
  aggregate conventions. The editor or worker reports the limitation.
