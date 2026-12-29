- Projects retain custom type definitions, categories and stable IDs across
  saves. When no type assignments remain, projects that have issued type or
  category IDs use format version 7, even after undo. Projects with neither
  assignments nor issued IDs still use version 6.
- The Rust project API validates grouped type edits and supports in-memory undo.
