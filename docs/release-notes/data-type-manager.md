- Open View → Data Type Manager with Ctrl+T to search built-in and project
  types, organize categories and follow references between definitions.
- Edit structures and unions with an interactive memory strip showing field
  offsets, bitfields and padding for the open binary. Choose ABI packing or
  set offsets and size manually.
- Create enums, typedefs, function types and forward declarations. Build
  nested types with pointers and arrays, including pointers to the draft.
- Reject enum values longer than 64 characters so pasting a long number
  cannot silently save a different value.
- Check layouts and dependent types before applying changes. Undo and redo
  project type changes independently of annotations. Save definitions in
  the project file. Annotation JSON does not contain project types.
- Type editing is unavailable for x86-64 Mach-O.
