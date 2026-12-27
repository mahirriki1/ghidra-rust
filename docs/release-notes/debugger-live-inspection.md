- Browse live memory mappings on Linux and Windows x64. Jump from executable
  regions, live instructions and Windows module entries to the open image
  when file identity, bytes and an exact instruction match. Browsing turns
  off Follow RIP and leaves execution counts unchanged.
- Watch up to 16 register or address expressions at stops. Brackets read a
  single eight-byte little-endian value.
- Preview and verify changes to general registers, arithmetic flags or up to
  32 bytes of private writable non-executable memory in frame 0. Changes
  affect only the live process, can crash it and have no undo.
- Run to a selected live instruction. Interrupting the run clears its
  temporary destination. Set address-based conditions, skipped hits,
  one-shot breakpoints and logpoints on both platforms.
- Use Linux hardware execution points and one-byte data watchpoints where
  GDB and the CPU allow them. Linux relaunch is unavailable with advanced
  points still present. Windows supports software breakpoints only.
- Stop Windows debug strings at the first terminator so unrelated bytes
  following the message stay out of Output.
