"""Build original static-analysis fixtures. Never execute the generated files."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "tests" / "fixtures" / "architectures"


def run(*argv):
    print(subprocess.list2cmdline([str(arg) for arg in argv]), flush=True)
    subprocess.run(argv, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--rust-lld", required=True)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(exist_ok=False, parents=True)
    clang = [args.clang, "--no-default-config", "-O1", "-ffreestanding",
             "-fno-stack-protector", "-fno-pic"]
    link = [args.rust_lld, "-flavor", "gnu", "-e", "total_readings", "-Ttext=0x10000"]
    source = SOURCES / "arithmetic.c"
    for case, flags in [("arm", []), ("thumb", ["-mthumb"]), ("mixed", ["-DMIXED_ARM"])]:
        obj = out / f"{case}.o"
        run(*clang, "--target=armv7a-linux-gnueabihf", "-mfloat-abi=hard",
            *flags, "-c", source, "-o", obj)
        run(*link, "-m", "armelf_linux_eabi", "-o", out / f"{case}.elf", obj)


if __name__ == "__main__":
    main()
