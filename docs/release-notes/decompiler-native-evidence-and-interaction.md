- Pin up to eight functions in the Decompiler and switch between them with
  ordinary navigation history. Tabs remember an exact displayed instruction
  without retaining an extra copy of each analysis result.
- Select a verified local or global to underline its occurrences and step
  through them with the title-row arrows. Address-taken stack locals can
  now share a selection with their verified declarations and uses.
- Collapse multiline pseudocode blocks and reveal hidden selections on
  navigation. Change individual verified integer displays to hex, decimal,
  binary, octal or a character and undo the change. Pins, folds and integer
  displays reset when the binary or project is reopened.
- Inspect stack accesses and candidate field layouts in **Decompiler →
  Evidence**. Review observed offsets as a new Data Type Manager draft.
  Applying the draft and assigning the type are separate choices.
- Follow marked indirect-call suggestions in Graph, Listing and the
  Decompiler. Back returns to the machine call. Only a constant register
  or a checked read-only pointer slot can suggest a destination. Writable
  callbacks and ambiguous receivers stay unresolved. Suggestions do not
  create direct references or prototypes.
- Browse candidate MSVC PE and named x86-64 ELF virtual tables on request,
  inspect their slots in Listing and follow known methods. A link to a
  single root base requires a separate matching primary table. Missing RTTI,
  complex names, unsupported relocations and scan limits can hide candidates.
- Jump from a call to the exact row of a scanned table when both the
  pointer slot and method address match. Shared method names alone do
  not identify a virtual call.
- On AArch64, suppress a spurious argument on an untyped direct call when
  the callee provably overwrites the return-buffer register before use.
  Reopening an older project clears affected AArch64 pseudocode and its
  mappings while preserving compatible graphs and analyst edits.
