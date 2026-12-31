# Architecture coverage

Use **File > Open binary** for linked images and supported object files.
Choose **File > Open with loader** to select a Mach-O slice, specify a
firmware map or inspect a managed file. The [headless tool](headless.md#format-inspection-and-loader-options)
offers the same choices. Opening an input for static analysis never runs it.

## Native inputs

| Image | Interpretation | Scope |
| --- | --- | --- |
| Linked x86 and x86-64 ELF, PE, thin Mach-O | Container-specific compiler models | Existing native analysis and type tools |
| Linked little-endian AArch64 ELF and PE | AAPCS64 or Windows ARM64 PE32+ | Four-byte instructions and 64-bit pointers |
| Linked Apple Silicon Mach-O | Baseline arm64, arm64v8, selected arm64e | Apple 64-bit model, symbolic pointer authentication |
| ARM EABI5 ELF32 | Little-endian A32 and Thumb, base or hard-float ABI | Experimental mixed-mode flow and pseudocode |
| RISC-V ELF32 or ELF64 | Little-endian ILP32D or LP64D with RVC | Types, prototype overrides, direct flow and pseudocode |
| MIPS32 and MIPS32r2 ELF | O32, little- or big-endian | Experimental ordinary delay slots, flow and pseudocode |
| PowerPC ELF | Big-endian 32-bit SysV or little-endian 64-bit ELFv2 | Experimental direct flow and pseudocode |
| ELF relocatable or standard COFF object | Little-endian x86, x86-64 or AArch64 | Synthetic section addresses and selected local relocations |
| Raw firmware | User-selected processor, sparse regions and entry | Explicit map with the corresponding ELF compiler model |

Native analysis requires file-backed code. Loading a header does not
establish that a particular function can be decoded or rendered. Each
instruction must fit in executable file-backed bytes. Symbolic, indirect,
or overlapping control flow can leave a partial graph. Pseudocode selection
uses only real engine addresses and may omit optimized-away instructions.
The type editor and ABI-specific debug recovery are independent capabilities.
ARM32, MIPS and PowerPC have no manual type-layout or prototype editor yet.

## ARM and Thumb

The linked loader checks EABI5 flags and uses the entry, function symbols
and `$a`, `$t` and `$d` mapping symbols. The low bit marks a Thumb function
in ELF. Listing addresses are even, with word alignment for ARM and halfword
alignment for Thumb. A wide Thumb instruction needs all four bytes. A
predicated return preserves the continuation when the predicate is false.

Text before an established mode and literal data stay out of the decoder.
Conflicting mode evidence fails closed. Stripping removes evidence and can
leave interworking, IT blocks, indirect targets or floating-point parameter
inference incomplete. The worker cannot infer a missing mode transition
from a successful trial decode. Explicit firmware maps can separate modes.

## Raw firmware

The desktop retains the inspected file identity and digest until Open.
If format inspection fails, **Choose raw firmware…** makes a new explicit
selection and verifies it independently. A failed inspection cannot
authorize a memory map.

Select the processor and an entry address. Use up to 64 nonempty rows in
ascending virtual address order. Each row has this form.

```text
kind name file-offset address file-size [memory-size]
```

Use unsigned decimal or `0x` hexadecimal values. Names contain 1 to 64 bytes
without whitespace or controls. File offsets are relative to the original
input. Regions cannot overlap in memory. Backed bytes must fit the input,
including when one range is mapped at more than one address. The sum of
backed sizes is bounded by the image budget.

| Processor key | Code kind | Meaning |
| --- | --- | --- |
| `arm`, `armhf` | `arm` or `thumb` | ARM EABI base or hard-float, respectively |
| `x86`, `x86-64`, `aarch64` | `code` | Little-endian ELF compiler conventions |
| `rv32d`, `rv64d` | `code` | RISC-V double-float with compressed instructions |
| `mipsel`, `mips` | `code` | O32 little- or big-endian, respectively |
| `ppc64le`, `ppc` | `code` | PowerPC64 LE ELFv2 or PowerPC32 BE SysV |

For example, this map skips a 256-byte header, maps 4 KiB of Thumb code and
provides 8 KiB of RAM initialized by the next 32 bytes. Choose `arm` and
entry `0x08000000`. The file must contain at least `0x1120` bytes.

```text
thumb flash 0x100 0x08000000 0x1000
data ram 0x1100 0x20000000 0x20 0x2000
```

Only `data` may have a zero-filled tail. For all-zero RAM, use a file size
of zero and specify the memory size. Gaps stay unmapped. Code must be fully
backed and aligned, including the entry. Specify a Thumb entry without
setting bit zero. The map does not emulate reset vectors, devices or paging.

## RISC-V ELF and signatures

Linked files must have `e_flags = 0x5`. The selected languages are
`RISCV:LE:32:default:gcc` and `RISCV:LE:64:default:gcc`. Both allow 16- and
32-bit instruction prefixes and require even code addresses. RV32 mappings
must fit the 32-bit address space.

Project types, data definitions, type libraries and manual signatures use
the selected ILP32D or LP64D layout. The default and **RISC-V psABI**
choices use the double-float convention. Named arguments use `a0` through
`a7` and `fa0` through `fa7`, including eligible flattened aggregates.
A two-word argument can split between `a7` and the incoming stack.
Large objects can require an indirect parameter or a hidden result
pointer. A variadic signature describes the fixed prefix only. Unions use
integer classification. Unsupported layouts, including padding that cannot
fit the physical register pieces, are rejected before changing a signature.

The pinned default language definitions provide the double-float compiler
models. The engine requires joined register pieces to total the type size.
An aggregate that needs absent physical bytes for padding cannot be installed
through this API. Extra ELF flags, soft- or single-float conventions, uncompressed-only
images, embedded-register ABIs, long instructions, GP initialization,
RISC-V object relocations and DWARF prototype recovery are outside coverage.

## Relocatable objects

Object sections have deterministic synthetic addresses beginning at
`0x10000`. A function symbol can provide the initial selection. There is
no process entry point. The worker applies supported local fixups to a
private analysis image and preserves the original file and its hash.
Virtual reads show relocated values. A project embeds or verifies the
original object and reconstructs the view when reopened.

| Object | Supported fields |
| --- | --- |
| ELF x86 and x86-64 | PC32, PLT32, 32, plus 32S and 64 for x86-64 |
| ELF AArch64 | ABS32, ABS64, PREL32, CALL26 and JUMP26 |
| COFF i386 and AMD64 | REL32, 32-bit absolute and image-relative addresses, plus AMD64 REL32_1 through REL32_5 and ADDR64 |
| COFF ARM64 | REL32, ADDR32, ADDR32NB, ADDR64 and BRANCH26 |

An unresolved field leaves a gap to prevent a placeholder from becoming
a direct call or pointer. Unsupported fixups, out-of-range values or
overlapping fields stop loading. This is single-object analysis. No
archive extraction, external resolution, final linker placement, TLS,
GOT synthesis or COMDAT selection is attempted.

## MIPS, PowerPC and byte order

For MIPS O32 the worker checks ELF flags and the ABI supplement when present.
A transfer and its ordinary delay slot occupy distinct listing rows. The
pinned translator combines their p-code. The slot has its own byte span
and is re-read separately for memory evidence. A return's slot can supply
its result. Conditional flow resumes after the slot. Annulled, nested,
missing or conflicting delay slots may stop analysis. MIPS16, microMIPS,
N32/N64 and PIC target reconstruction are excluded.

PowerPC32 requires big-endian ELF with zero ABI flags. PowerPC64 requires
little-endian ELFv2. ELFv1 function descriptors, VLE, prefixed instructions,
alternate local entry points and TOC-based target reconstruction are outside
this model. Both processors use four-byte instruction boundaries.

Register aliases and automatic UTF-16 string scans follow the input byte
order. Memory search offers explicit UTF-16LE and UTF-16BE literals.
The string scanner recognizes the printable ASCII subset of those
encodings. It scans both byte alignments.

## Universal Mach-O and Apple Silicon

Inspect a FAT32 or FAT64 table, then select a supported thin linked
image by its zero-based index. The worker validates up to 32 entries,
file bounds, alignment, disjoint ranges, and CPU and subtype agreement
with the inner headers. Inspection may list processors that cannot be
opened. File offsets, the hash and input protection refer to the entire
container. Changing any slice after inspection invalidates the selection.

The Apple model admits ARM64 subtypes 0, 1, 2 and `0x80000002`.
The arm64e translator keeps pointer authentication operations visible.
Authenticated pointers are opaque. Chained fixups, kernel pointer
authentication ABIs, unknown subtype bits, ARM64EC and ARM64_32 are
unsupported. Treat indirect `BR` and `BLR` targets as potentially unresolved.

## Managed inspection

Use **Open with loader** or `--inspect` on one JVM `.class` file or an
IL-only .NET PE with compressed `#~` metadata tables. The native reader
lists methods, signatures, code file offsets, bytecode, explicit branch
destinations, switches, exception regions and declared call references.
No JDK, CLR or Python interpreter is required by the desktop or worker.
A declared method does not establish a runtime dispatch target.

Offsets are relative to each method's first code byte. Inspection verifies
instruction boundaries and handler ranges. It does not run a bytecode
verifier, evaluate bootstrap methods, resolve assemblies or open archives.
Unsupported signatures, mixed-mode images, precompiled native headers and
malformed bodies can stop inspection. The reader accepts JVM major versions
45 through 71 within the supported structure. The bounded inventory admits
up to 4,096 methods, 256 KiB of code, 32,768 instructions, 32,768 branch
targets, 4,096 handlers and 1 MiB of label text across the entire file.
Branch targets must be instruction starts. For [prefixed CIL instructions](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.emit.opcodes.br),
only the first prefix is a valid destination.

Managed inspection is read-only. It has no native CFG, pseudocode,
annotations or project replay. The pinned JVM specification depends on
dynamic entry and invocation injections and a populated constant pool.
The pinned engine has no ready class-file pipeline or CIL language.
See [JVM class files](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html),
[JVM instructions](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html)
and [ECMA-335](https://ecma-international.org/publications-and-standards/standards/ecma-335/).

## Projects, discovery and fixtures

Use **Save project** for explicit maps and universal slices. A JSON
annotation sidecar has no map or slice identity. Version 10 projects
bind these selections, object layouts, ARM modes, MIPS, PowerPC and Apple
variants to the worker's fresh metadata. Manual edits and compatible
extension records survive reopen. Saved evidence retains its provenance.
[Project formats](analysis.md)

Function-start pattern scans cover x86-64 ELF and PE, while pointer-table
recovery covers x86-64 ELF. Windows ARM64 PE supports selected unwind
records and import veneers. [Discovery details](analysis.md)

Linux x64 and Windows x64 are the packaged desktop platforms. Analyzing a
foreign image on x64 does not validate a native build for that processor.
Use the [compiler fixture guide](../tests/fixtures/architectures/README.md)
for the expanded matrix and [baseline fixtures](../tests/fixtures/README.md#aarch64)
for AArch64 and RISC-V.

```sh
cargo test --locked --test aarch64
cargo test --release --locked --test aarch64
cargo test --locked --test riscv
```
