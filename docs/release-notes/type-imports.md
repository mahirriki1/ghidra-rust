- Import ordered local UTF-8 C headers or paste declarations in the Data Type
  Manager. Review field offsets, padding, bitfields, enums, callbacks and
  referenced definitions for the open program's ABI before applying edits.
- Select individual definitions and resolve conflicts by keeping, renaming,
  completing forward declarations or replacing existing types. Completing a
  forward declaration preserves local notes on unchanged aliases and callbacks.
  Compare layouts and undo or redo the batch as one project edit.
- Export a type, category subtree or whole project type set as a versioned
  `.grtypes` library. Preview the dependency list and save to a new file.
  Imports require a matching ABI and stay editable without the original library.
- Choose from original Common C, Linux, ELF, Mach-O and Windows SDK subset
  collections. The available sets depend on the open program's layout.
  Local headers can supply additional declarations.
- Inspect source names, versions, declaration lines and SHA-256 digests on
  imported types. Projects with source history use version 9. Earlier readers
  may reject them. JSON annotation files still exclude project types.
- Header import accepts up to 32 inputs and 2 MiB per batch. Includes are
  ignored with a notice. Macros, conditional branches, function bodies and
  unsupported ABI constructs require simplified declarations before import.
