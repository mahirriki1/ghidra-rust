- Projects can retain custom type definitions, categories and stable IDs across
  saves. Projects that have issued type or category IDs use format version 7,
  even after undo. Older desktops may reject them. Other saves still use version 6.
- The Rust project API validates grouped type edits and supports in-memory undo.
  The desktop preserves the definitions on reopen and save. Editing types in the
  desktop and applying them to pseudocode are planned separately.
