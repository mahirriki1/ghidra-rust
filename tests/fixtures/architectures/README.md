# Architecture and format fixtures

All generated inputs are static analysis data. Never run the linked files
or the managed bytecode. Keep the compiler products in an ignored private
directory. The native application does not use these build-time compilers,
Python, a JVM or a CLR to read an image.

## Reproduce the inputs

The [builder](../../../scripts/build-architecture-fixtures.py) needs a
Clang frontend with x86, ARM, Thumb and AArch64 code generation, plus a
multitarget LLD with LTO for RISC-V, MIPS and PowerPC. Check
`clang --no-default-config --print-targets` first. The builder passes
explicit targets and ignores the compiler's default configuration.
Use an output directory that does not exist.

The Windows fixture run used Clang 20, Rust 1.98.1's x64 MSVC `rust-lld`,
JDK 23 `javac --release 17` and the .NET Framework 4.x C# compiler.
Adjust the tool paths for your installation.

```powershell
$hostTools = Join-Path (rustc --print sysroot) 'lib\rustlib\x86_64-pc-windows-msvc\bin'
$out = Join-Path (Get-Location) 'target\architecture-fixtures'
python scripts/build-architecture-fixtures.py `
  --clang 'C:\Program Files\Windhawk\Compiler\bin\clang-20.exe' `
  --rust-lld (Join-Path $hostTools 'rust-lld.exe') `
  --javac 'C:\Program Files\Java\jdk-23\bin\javac.exe' `
  --csc "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" $out
$env:GHIDRA_RUST_TEST_ARCHITECTURES = $out
$env:GHIDRA_RUST_TEST_RV32_ELF = Join-Path $out 'rv32.elf'
$env:GHIDRA_RUST_TEST_RV64_ELF = Join-Path $out 'rv64.elf'
cargo test --locked --features test-hooks --test architectures -- --include-ignored --test-threads=1
cargo test --locked --features test-hooks --test riscv -- --include-ignored --test-threads=1
cargo test --locked --features test-hooks --test headless_queries -- --ignored explicit_firmware_modes_bound_manual_edits_and_project_replay universal_tables_with_swapped_fields_round_trip_through_the_console --test-threads=1
cargo test --locked --features test-hooks --lib riscv_compiler_prototypes_have_exact_physical_storage -- --ignored --test-threads=1
```

The managed compiler options are optional for building only the native
fixtures. In that case append `--skip managed_` to the architecture test
command. Other compiler versions can produce different addresses and
instruction sequences. Check disassembly before changing any expectation.

## Independent checks

Use LLVM's `llvm-objdump -dr` and `llvm-readobj`, or `readelf -h -s -A`
for ELF. Select the matching triple for each invocation when comparing
several instruction sets. Inspect Mach-O CPU headers, symbol addresses
and slice offsets with LLVM. Compare the generated FAT32 file byte for
byte against `llvm-lipo -create x86_64.macho arm64.macho -output other.macho`.
The FAT64 packing is a separate test of the wider table fields. Console
tests also reverse the table byte order in each container.

For RISC-V objects compare the entire relocated `.text` and `.data` with
the corresponding LLD image linked with `--no-relax`. Both comparison
objects use `-mno-relax`. The separate `aligned` inputs retain removable
padding and should fail closed because LLD can change instruction offsets
even when other relaxations are disabled. Inspect
`llvm-objdump -dr` to identify the AUIPC/JALR pair and `readelf -rW` for
the high and low relocations. For the separate DWARF images, inspect
`llvm-dwarfdump --debug-info` for entry register locations and the
`RvGauge` member offsets. Never run the fixtures.

| Input | Independent observations |
| --- | --- |
| `arm.elf` and `soft.elf` | Hard-float and base EABI5 respectively. A32 leaf at `0x10000`, conditional return at `0x10014`, fallthrough at `0x10018`, call at `0x1001c` |
| `thumb.elf` | Four-byte Thumb ADD then two-byte ADDS and BX, call at `0x10012` |
| `mixed.elf` | A32 conditional return followed by a BLX at `0x10018` into the Thumb leaf |
| `rv32.elf` and `rv64.elf` | The call from `0x10024` to `0x10000` is two bytes on RV32 and four on RV64. Both ELF headers report RVC and the double-float ABI. |
| `proto32.elf` and `proto64.elf` | `weighted` takes `fa0`, `a0` and `fa1`. `split_last` consumes `a7`, then the incoming stack. `small_stack` reads stack slots at offsets 0 and 4 on RV32, 0 and 8 on RV64. `bank_limit` reads an indirect packet at `16(sp)` on RV32 and uses `fa0` and `a6` on RV64. Check the [C declarations](../prototype_abi.c) and generated loads. |
| `dwarf32.elf` and `dwarf64.elf` | `calibrate` uses floating register 10, integer register 10 and floating register 11. `RvGauge` member offsets are 0, 4 and 8 on RV32, or 0, 8 and 16 on RV64. |
| `refs-aarch64.o` and `refs-aarch64.obj` | The linked ELF and PE code has identical bytes. ADRP targets the next page. The load, store and ADD are at text offsets `0x4`, `0x14` and `0x20`. |
| `refs-mips.elf` and `refs-mipsel.elf` | The load is at `0x10008`. The address at `0x10020` and the store at `0x10038` are both in return delay slots. |
| `rel-*` | Separate functions, a local call, a stored function pointer and an unresolved external call. The relocation records identify their exact fields. |
| `mipsel.elf` and `mips.elf` | O32 MIPS32r2. The return at `0x10008` has an ADDIU result in its slot. BEQZ at `0x10014` has successors `0x1001c` and `0x10024`. JAL at `0x1002c` calls the leaf. |
| `ppc.elf` and `ppc64le.elf` | The 32-bit BE and 64-bit LE entries are `0x1000c` and `0x10020`. BL at `0x10028` or `0x10048` calls `0x10000`. |
| `fat.macho` and `fat64.macho` | x86-64 and arm64 thin images begin at offsets `0x1000` and `0x4000` in the same file. |
| `arm64e-tagged.macho` | Clang emitted PACIBSP, RETAB and AUTIBSP. The unsigned linked image has the original compiler object's versioned subtype restored because this LLD normalizes it to baseline arm64. |
| `arm64v8-tagged.macho` | Baseline unsigned arm64 output with just the subtype changed. This checks header selection and baseline code. |
| `Fields.class` | `javap` reports field accesses at 2, 6 and 9. The catch-all range is `[0,6)` with handler at 12. |
| `Fields.dll` | PEReader gives `03027B010000045880020000047E020000042A` for Adjust. Sample has a finally clause protecting `[0,10)` with handler `[10,17)`. |
| `Readings.class` | `javap -p -s -c Readings.class` gives `(IZ)I`, IFEQ from 1 to 11, INVOKESTATIC at 5 and GOTO to 12. The switch keys 2, 7 and 80 select 36, 39 and 42. The exception interval is `[0,4)` with handler at 5. |
| `Readings.dll` | A read-only `System.Reflection.Metadata` PEReader gives MethodDef `0x06000002`, signature blob `0002080802`, body `032d02162a0228010000062a` and a call at 6 to MethodDef 1. The switch selects 28, 31, 34 and 37. The exception interval is `[0,7)` with handler at 7. |

The [worker tests](../../architectures.rs) also check original file identity,
project persistence, exact instruction mappings, unsupported flags, missing
slots, bad table bounds, invalid references and branches into operands.
The tagged Apple derivatives are explicitly synthetic. Do not treat them
as signed production images or evidence of authenticated pointer recovery.
