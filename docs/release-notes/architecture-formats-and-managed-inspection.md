- Open little-endian ARM EABI5 executables with ARM and Thumb regions. The
  worker uses entry, function and mapping symbols to select the instruction
  mode and keeps embedded data out of executable ranges.
- Choose File > Open with loader to map raw firmware. Select a processor,
  entry point and up to 64 code or data regions, including sparse address
  ranges and zero-filled RAM. The headless tool accepts the same settings.
- Define types and edit prototypes for RV32 ILP32D and RV64 LP64D with RVC.
  Signature storage accounts for integer and floating-point arguments,
  aggregate returns and values split between a register and the stack.
  Review embedded DWARF types and recover scalar prototypes on linked
  images when entry registers agree with the compiler model.
  Earlier RISC-V projects need fresh discovery for register-based address
  references. Compatible decompilations and manual edits are preserved.
- Analyze supported little-endian x86, x86-64 and AArch64 ELF and COFF
  objects in a synthetic address space. Resolve supported AArch64 page
  and low-offset pairs for local data. RISC-V ELF objects support selected
  local fixups without linker relaxation. Unresolved relocation fields leave
  gaps, and unsupported relocations stop loading.
- Inspect MIPS32 O32 ELF in either byte order. Ordinary delay slots appear
  as separate instructions. Compressed modes and annulled slots are excluded.
- Analyze PowerPC32 big-endian SysV and PowerPC64 little-endian ELFv2
  executables. Indirect and TOC-based call recovery can be incomplete.
- Inspect and select individual slices of 32-bit and 64-bit universal Mach-O
  containers. Saved projects retain the selected index and whole-file identity.
- Recognize Apple arm64v8 and selected user-mode arm64e headers. Pointer
  authentication stays symbolic and chained fixups remain unresolved.
- Scan native-order UTF-16 strings on big-endian inputs and choose UTF-16BE
  explicitly in memory searches.
- Inspect single JVM classes and supported IL-only .NET libraries or
  executables in Open with loader or with --inspect. Browse method signatures,
  bytecode, branch and switch destinations, exception regions and declared
  method and field references without executing the input.
  Managed inspection has no native decompiler or editable project.
- Save new image interpretations in version 10 projects. Use project saves
  for explicit firmware maps and Mach-O slices because a binary-only JSON
  sidecar cannot distinguish interpretations of the same file.
