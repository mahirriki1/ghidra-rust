"""Build only original, deterministic measurement inputs. Never execute the fixtures."""

import functools
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = {"sample": 0, "expanded": 2 << 20, "medium": 8 << 20, "dense": 8 << 20, "large": 32 << 20}
EXTRA_FUNCTIONS = 1024
DENSE_MARKER = bytes.fromhex("a4 f6 bc bd 86 f9 e5 9a d9 94 97 aa cf b1 cb 81")


def dense_fixture(binary, symbols):
    """Finish a new measurement image from our just-linked fixture only."""
    source = binary.read_bytes()
    size = PAYLOAD["dense"]
    at = source.find(DENSE_MARKER)
    if (at < 0 or source.count(DENSE_MARKER) != 1 or at + size > len(source)
            or any(memoryview(source)[at + len(DENSE_MARKER):at + size])):
        raise ValueError("generated dense fixture does not have one complete mapped payload")
    # Keep the same functions, byte count and search hit. High-bit data
    # cannot add ASCII/UTF-16LE strings or match the 6E in the search marker.
    # Write a separate file and never modify a binary passed to an analyzer.
    result = binary.with_name("dense" + binary.suffix)
    high = bytes(i | 128 for i in range(256))
    with result.open("xb") as output:
        output.write(source[:at])
        for offset in range(0, size, 65536):
            block = hashlib.shake_256(DENSE_MARKER + offset.to_bytes(4, "little")).digest(65536)
            output.write(block.translate(high))
        output.write(source[at + size:])
    return result, symbols


@functools.lru_cache
def msvc():
    # No installed libraries or headers needed for the freestanding sample.
    locator = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    installation = subprocess.check_output(
        [locator, "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath", "-utf8"], encoding="utf-8").strip()
    if not installation:
        raise ValueError("install the MSVC x64 build tools")
    vc = Path(installation) / "VC"
    version = (vc / "Auxiliary/Build/Microsoft.VCToolsVersion.default.txt").read_text().strip()
    return vc / "Tools/MSVC" / version / "bin/Hostx64/x64"


def compiler():
    if sys.platform == "win32":
        return "MSVC x64 " + msvc().parents[2].name
    return subprocess.check_output(["gcc", "--version"], text=True).strip()


def windows_fixture(work):
    binary = work / "fixture.exe"
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("CL", "_CL_", "LINK", "_LINK_")}
    subprocess.run([msvc() / "cl.exe", "/nologo", "/c", "/Od", "/GS-", "/Zl", "/Brepro", "fixture.c"],
                   env=env, cwd=work, check=True, stdout=subprocess.DEVNULL)
    subprocess.run([msvc() / "link.exe", "/nologo", "/nodefaultlib", "/entry:main", "/subsystem:console",
                    "/incremental:no", "/opt:noref,noicf", "/Brepro", "/map:fixture.map",
                    "/out:fixture.exe", "fixture.obj"], env=env, cwd=work, check=True, stdout=sys.stderr)
    # LINK /MAP gives exact VAs without reading a PE in the benchmark driver.
    lines = (work / "fixture.map").read_text(errors="replace").splitlines()
    symbols = {}
    for line in lines:
        match = re.match(r"\s*[0-9a-f]+:[0-9a-f]+\s+(\S+)\s+([0-9a-f]+)\s", line, re.I)
        if match:
            symbols[match[1]] = int(match[2], 16)
    return binary, symbols


def build(directory, name, *, freestanding=False):
    work = directory / name
    work.mkdir()
    portable = freestanding or sys.platform == "win32"
    source = (ROOT / "tests/fixtures" / ("desktop.c" if portable else "sample.c")).read_bytes()
    size = PAYLOAD[name]
    if size:
        # The payload is mapped and file-backed, so scans must actually visit it.
        init = ",".join(map(str, DENSE_MARKER)) if name == "dense" else "1" if portable else f"1, [{size-1}] = 2"
        source += f"\nconst unsigned char payload[{size}] = {{{init}}};\n".encode()
        prefix = "ENTRY " if portable else ""
        source += "".join(f"{prefix}int extra_{i:04}(void) {{ return {i}; }}\n"
                          for i in range(EXTRA_FUNCTIONS)).encode()
    (work / "fixture.c").write_bytes(source)
    if sys.platform == "win32":
        linked = windows_fixture(work)
        return dense_fixture(*linked) if name == "dense" else linked
    binary = work / "fixture"
    flags = ["-nostdlib", "-Wl,-e,main"] if freestanding else ["-g"]
    subprocess.run(["gcc", *flags, "-O0", "-fno-pie", "-no-pie", "-fno-inline",
                    f"-ffile-prefix-map={work}=/fixtures", "fixture.c", "-o", binary],
                   cwd=work, check=True)
    symbols = {fields[2]: int(fields[0], 16) for fields in
               (line.split() for line in subprocess.check_output(
                   ["nm", "--defined-only", binary], text=True).splitlines()) if len(fields) == 3}
    return dense_fixture(binary, symbols) if name == "dense" else (binary, symbols)
