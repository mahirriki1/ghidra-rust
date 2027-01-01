"""Build original static-analysis fixtures. Never execute the generated files."""
import argparse
from pathlib import Path
import subprocess
import struct

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "tests" / "fixtures" / "architectures"


def run(*argv):
    print(subprocess.list2cmdline([str(arg) for arg in argv]), flush=True)
    subprocess.run(argv, check=True)


def universal(out, wide):
    # Original Clang/LLD images and Apple's big-endian fat table.
    # The FAT32 bytes are also checked against LLVM lipo.
    data = bytearray(8 + 2 * (32 if wide else 20))
    struct.pack_into(">II", data, 0, 0xcafebabf if wide else 0xcafebabe, 2)
    for index, (name, power) in enumerate([("x86_64", 12), ("arm64", 14)]):
        thin = (out / f"{name}.macho").read_bytes()
        cpu, subtype = struct.unpack_from("<II", thin, 4)
        offset = (len(data) + (1 << power) - 1) & -(1 << power)
        data.extend(bytes(offset - len(data)))
        data.extend(thin)
        if wide:
            struct.pack_into(">IIQQII", data, 8 + index*32, cpu, subtype, offset, len(thin), power, 0)
        else:
            struct.pack_into(">IIIII", data, 8 + index*20, cpu, subtype, offset, len(thin), power)
    (out / ("fat64.macho" if wide else "fat.macho")).write_bytes(data)


RISC_TARGETS = [
    ("ppc64le", "powerpc64le-linux-gnu", "elf64lppc", ["-mabi=elfv2", "-mcpu=power8"]),
    ("ppc", "powerpc-linux-gnu", "elf32ppc", ["-mcpu=powerpc"]),
    ("mips", "mips-linux-gnu", "elf32btsmip",
     ["-march=mips32r2", "-mabi=32", "-Xclang", "-target-feature", "-Xclang", "+noabicalls"]),
    ("mipsel", "mipsel-linux-gnu", "elf32ltsmip",
     ["-march=mips32r2", "-mabi=32", "-Xclang", "-target-feature", "-Xclang", "+noabicalls"]),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--rust-lld", required=True)
    parser.add_argument("--javac", help="also build the JVM class with this JDK")
    parser.add_argument("--csc", help="also build the managed library with this C# compiler")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(exist_ok=False, parents=True)
    if args.javac:
        run(args.javac, "--release", "17", "-g:none", "-proc:none", "-d", out,
            SOURCES / "Readings.java", SOURCES / "Fields.java")
    if args.csc:
        for name in ["Readings", "Fields"]:
            run(args.csc, "/nologo", "/target:library", "/optimize+", "/debug-",
                f"/out:{out / name}.dll", SOURCES / f"{name}.cs")
    clang = [args.clang, "--no-default-config", "-O1", "-ffreestanding",
             "-fno-stack-protector", "-fno-pic"]
    link = [args.rust_lld, "-flavor", "gnu", "-e", "total_readings", "-Ttext=0x10000"]
    source = SOURCES / "arithmetic.c"
    for case, flags in [
        ("arm", []), ("soft", []), ("thumb", ["-mthumb"]), ("mixed", ["-DMIXED_ARM"]),
    ]:
        obj = out / f"{case}.o"
        abi = "soft" if case == "soft" else "hard"
        target = "armv7a-linux-gnueabi" if case == "soft" else "armv7a-linux-gnueabihf"
        run(*clang, f"--target={target}", f"-mfloat-abi={abi}",
            *flags, "-c", source, "-o", obj)
        run(*link, "-m", "armelf_linux_eabi", "-o", out / f"{case}.elf", obj)

    # Some Windows Clang distributions include the target frontend but
    # omit the corresponding machine backend. LLD uses LLVM's LTO backend.
    for width, abi in [(32, "ilp32d"), (64, "lp64d")]:
        for prefix, src, entry, flags in [
            ("rv", "riscv_calls.c", "reading_total", []),
            ("proto", "prototype_abi.c", "weighted", []),
            ("dwarf", "architectures/riscv_debug.c", "adjust_tick", ["-g", "-gdwarf-4"]),
        ]:
            bc = out / f"{prefix}{width}.bc"
            run(*clang, f"--target=riscv{width}-linux-gnu", f"-march=rv{width}gc",
                f"-mabi={abi}", *flags, "-fno-optimize-sibling-calls", "-c", "-emit-llvm",
                SOURCES.parent / src, "-o", bc)
            run(args.rust_lld, "-flavor", "gnu", "-m", f"elf{width}lriscv",
                "-e", entry, "--lto-O1", "-Ttext=0x10000",
                "-o", bc.with_suffix(".elf"), bc)

    for cpu in ["x86_64", "aarch64", "i686"]:
        for system, extension in [("linux-gnu", "o"), ("pc-windows-msvc", "obj")]:
            run(*clang, f"--target={cpu}-{system}", "-DRELOCATABLE", "-ffunction-sections",
                "-fno-asynchronous-unwind-tables", "-c", source,
                "-o", out / f"rel-{cpu}.{extension}")

    for name, triple, emulation, flags in RISC_TARGETS:
        bc = out / f"{name}.bc"
        run(*clang, f"--target={triple}", *flags, "-c", "-emit-llvm", source, "-o", bc)
        obj = bc
        if name == "ppc64le":
            # Preserve the linker-generated .TOC. symbol across LTO.
            obj = bc.with_suffix(".o")
            run(args.rust_lld, "-flavor", "gnu", "-m", emulation, "--lto-O1",
                "-r", "-o", obj, bc)
        run(*link, "-m", emulation, "--image-base=0", "--lto-O1", "-o", bc.with_suffix(".elf"), obj)

    for cpu in ["x86_64", "arm64"]:
        obj = out / f"{cpu}.macho.o"
        run(args.clang, "--no-default-config", f"--target={cpu}-apple-macos11", "-O1",
            "-ffreestanding", "-fno-stack-protector", "-c", source, "-o", obj)
        run(args.rust_lld, "-flavor", "darwin", "-arch", cpu, "-platform_version",
            "macos", "11.0", "11.0", "-e", "_total_readings", "-o", out / f"{cpu}.macho", obj)
    for wide in [False, True]:
        universal(out, wide)
    apple_variants(out, args.clang, args.rust_lld, source)
    data_references(out, clang, args.rust_lld)
    for width, abi in [(32, "ilp32d"), (64, "lp64d")]:
        riscv_objects(out, clang, args.rust_lld, width, abi)


def riscv_objects(out, clang, linker, width, abi):
    target = [f"--target=riscv{width}-linux-gnu", f"-march=rv{width}gc", f"-mabi={abi}"]
    link = [linker, "-flavor", "gnu", "-m", f"elf{width}lriscv", "--no-relax"]
    for prefix, source, flags in [
        ("abs", "riscv_object.c", ["-mcmodel=medlow", "-mno-relax"]),
        # Even with --no-relax, LLD removes R_RISCV_ALIGN padding.
        # Keep such objects separate from the byte-for-byte oracle.
        ("pcrel", "riscv_object.c", ["-mcmodel=medany", "-mno-relax"]),
        ("aligned", "riscv_object.c", ["-mcmodel=medany", "-mrelax", "-falign-functions=16"]),
        ("unresolved", "arithmetic.c", ["-DRELOCATABLE"]),
    ]:
        bc = out / f"{prefix}-rv{width}.bc"
        obj = bc.with_suffix(".o")
        run(*clang, *target, *flags, "-fno-optimize-sibling-calls",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-emit-llvm",
            "-c", SOURCES / source, "-o", bc)
        run(*link, "--lto-O1", "-r", "-o", obj, bc)
        if prefix in ("abs", "pcrel"):
            run(*link, "-e", "read_channel", "--image-base=0",
                "-Ttext=0x10000", "-Tdata=0x11000", "-o", bc.with_suffix(".elf"), obj)


def data_references(out, clang, linker):
    source = SOURCES / "references.c"
    # Give .text and .data the same page distance in each independently
    # linked image as in the analysis layout. Keep address relaxations off.
    for system, suffix in [("linux-gnu", "o"), ("pc-windows-msvc", "obj")]:
        obj = out / f"refs-aarch64.{suffix}"
        run(*clang, f"--target=aarch64-{system}", "-fno-asynchronous-unwind-tables",
            "-c", source, "-o", obj)
        if suffix == "o":
            run(linker, "-flavor", "gnu", "-m", "aarch64linux", "-e", "load_sample",
                "--image-base=0", "-Ttext=0x10000", "-Tdata=0x11000", "--no-relax", "-o", out / "refs-aarch64.elf", obj)
        else:
            run(linker, "-flavor", "link", "/nodefaultlib", "/entry:load_sample", "/opt:noref",
                "/subsystem:console", "/machine:arm64", "/base:0x10000",
                f"/out:{out / 'refs-aarch64.exe'}", obj)
    flags = ["-flavor", "gnu", "-e", "load_sample", "-Ttext=0x10000",
             "-Tdata=0x24000", "--image-base=0", "--no-relax"]
    for name, mode in [("arm", "-marm"), ("thumb", "-mthumb"), ("soft", "-marm")]:
        obj = out / f"refs-{name}.o"
        target = "armv7a-linux-gnueabi" if name == "soft" else "armv7a-linux-gnueabihf"
        abi = "soft" if name == "soft" else "hard"
        run(*clang, f"--target={target}", f"-mfloat-abi={abi}", mode,
            "-DREFERENCE_ABI", "-c", source, "-o", obj)
        run(linker, *flags, "-m", "armelf_linux_eabi", "-o", obj.with_suffix(".elf"), obj)
    for name, triple, emulation, args in [
        *RISC_TARGETS,
        ("rv32", "riscv32-linux-gnu", "elf32lriscv", ["-march=rv32gc", "-mabi=ilp32d"]),
        ("rv64", "riscv64-linux-gnu", "elf64lriscv", ["-march=rv64gc", "-mabi=lp64d"]),
    ]:
        bc = out / f"refs-{name}.bc"
        run(*clang, f"--target={triple}", *args, "-DREFERENCE_ABI", "-c", "-emit-llvm",
            source, "-o", bc)
        obj = bc
        if name == "ppc64le":
            obj = bc.with_suffix(".o")
            run(linker, "-flavor", "gnu", "-m", emulation, "--lto-O1", "-r", "-o", obj, bc)
        run(linker, *flags, "-m", emulation, "--lto-O1", "-o", bc.with_suffix(".elf"), obj)


def apple_variants(out, clang, linker, source):
    obj = out / "pac.macho.o"
    run(clang, "--no-default-config", "--target=arm64e-apple-macos11", "-O1",
        "-ffreestanding", "-fno-stack-protector", "-mbranch-protection=pac-ret+leaf+b-key",
        "-c", source, "-o", obj)
    for arch, code, name in [("arm64e", obj, "arm64e-tagged"), ("arm64", out / "arm64.macho.o", "arm64v8-tagged")]:
        # This LLD normalizes both linked headers to arm64 ALL. Retain the
        # unsigned compiler output, then independently vary only the tag.
        image = out / f"{arch}-unsigned.macho"
        run(linker, "-flavor", "darwin", "-arch", arch, "-platform_version",
            "macos", "11.0", "11.0", "-no_adhoc_codesign", "-e", "_total_readings", "-o", image, code)
        tagged = bytearray(image.read_bytes())
        subtype = struct.unpack_from("<I", code.read_bytes(), 8)[0] if arch == "arm64e" else 1
        if subtype not in [1, 2, 0x80000002]:
            raise ValueError("unrecognized Apple subtype")
        struct.pack_into("<I", tagged, 8, subtype)
        (out / f"{name}.macho").write_bytes(tagged)


if __name__ == "__main__":
    main()
