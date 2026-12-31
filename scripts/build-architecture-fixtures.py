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
            SOURCES / "Readings.java")
    if args.csc:
        run(args.csc, "/nologo", "/target:library", "/optimize+", "/debug-",
            f"/out:{out / 'Readings.dll'}", SOURCES / "Readings.cs")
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
        for prefix, src, entry in [
            ("rv", "riscv_calls.c", "reading_total"),
            ("proto", "prototype_abi.c", "weighted"),
        ]:
            bc = out / f"{prefix}{width}.bc"
            run(*clang, f"--target=riscv{width}-linux-gnu", f"-march=rv{width}gc",
                f"-mabi={abi}", "-fno-optimize-sibling-calls", "-c", "-emit-llvm",
                SOURCES.parent / src, "-o", bc)
            run(args.rust_lld, "-flavor", "gnu", "-m", f"elf{width}lriscv",
                "-e", entry, "--lto-O1", "-Ttext=0x10000",
                "-o", bc.with_suffix(".elf"), bc)

    for cpu in ["x86_64", "aarch64", "i686"]:
        for system, extension in [("linux-gnu", "o"), ("pc-windows-msvc", "obj")]:
            run(*clang, f"--target={cpu}-{system}", "-DRELOCATABLE", "-ffunction-sections",
                "-fno-asynchronous-unwind-tables", "-c", source,
                "-o", out / f"rel-{cpu}.{extension}")

    risc = [
        ("ppc64le", "powerpc64le-linux-gnu", "elf64lppc", ["-mabi=elfv2", "-mcpu=power8"]),
        ("ppc", "powerpc-linux-gnu", "elf32ppc", ["-mcpu=powerpc"]),
        ("mips", "mips-linux-gnu", "elf32btsmip",
         ["-march=mips32r2", "-mabi=32", "-Xclang", "-target-feature", "-Xclang", "+noabicalls"]),
        ("mipsel", "mipsel-linux-gnu", "elf32ltsmip",
         ["-march=mips32r2", "-mabi=32", "-Xclang", "-target-feature", "-Xclang", "+noabicalls"]),
    ]
    for name, triple, emulation, flags in risc:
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
