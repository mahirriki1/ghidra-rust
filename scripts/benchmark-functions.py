#!/usr/bin/env python3
"""Compare matched x86-64 function coverage with a trusted local Ghidra 12.2 installation."""

import argparse
import contextlib
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("benchmark-desktop.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
require, resources, windows = desktop.require, desktop.resources, desktop.WINDOWS
ROOT = desktop.ROOT
SCRIPT = ROOT / "scripts/ghidra/MatchedFunctions.java"
PERIOD = 0.01
MAX_IMAGE = 128 << 20
MAX_REPLY = 32 << 20
MAX_INSTRUCTIONS = 2048
TOOLS = ("rust", "ghidra")


def stage_input(args, folder):
    if args.input is None:
        require(not args.addresses and not args.kind, "--addresses and --kind require --input")
        require(not args.eight_functions or args.case in desktop.SCALE_CASES and args.case != "sample",
                "--eight-functions requires --case expanded, medium, dense or large")
        binary, symbols = desktop.fixtures.build(folder, args.case, freestanding=True)
        names = ["main", "branch_loop"]
        if args.eight_functions:
            # Span the generated function inventory without assuming that
            # the linker puts adjacent entries at a fixed stride or base.
            names.extend(f"extra_{i:04}" for i in (0, 1, 255, 512, 768, 1023))
        entries = [symbols[name] for name in names]
        require(len(set(entries)) == len(names) and all(0 < n < 2**63 for n in entries),
                "missing or aliased benchmark symbols")
        return binary, entries, "pe" if windows else "elf"
    require(not args.eight_functions, "choose explicit --addresses with --input")
    require(args.kind and args.addresses and len(args.addresses) <= 200,
            "trusted input requires --kind and --addresses")
    entries = [int(s, 16) for s in args.addresses.split(",")]
    require(1 <= len(entries) <= 8 and len(entries) == len(set(entries))
            and all(0 <= n < 2**63 for n in entries), "expected 1–8 distinct user-space addresses")
    require(args.input.is_file() and 0 < args.input.stat().st_size <= MAX_IMAGE,
            "expected a trusted local image up to 128 MiB")
    binary = folder / ("fixture.exe" if args.kind == "pe" else "fixture")
    with args.input.open("rb") as src, binary.open("xb") as dest:
        while block := src.read(1 << 20):
            require(dest.tell() + len(block) <= MAX_IMAGE, "input grew beyond 128 MiB")
            dest.write(block)
    require(0 < binary.stat().st_size, "empty staged input")
    return binary, entries, args.kind


def ghidra_args(home, java):
    # Launch the foreground AnalyzeHeadless class directly. This avoids
    # LaunchSupport -save changing the user's selected JDK between runs.
    props = (home / "Ghidra/application.properties").read_text().splitlines()
    require("application.version=12.2" in props and "application.release.name=PUBLIC" in props,
            "expected an official Ghidra 12.2 PUBLIC installation")
    jar = home / "Ghidra/Framework/Utility/lib/Utility.jar"
    require(jar.is_file(), "missing Ghidra Utility.jar")
    options = []
    for line in (home / "support/launch.properties").read_text().splitlines():
        key, _, value = line.partition("=")
        if key in ("VMARGS", "VMARGS_WINDOWS" if windows else "VMARGS_LINUX") and value:
            options.append(value)
    require("-Djava.system.class.loader=ghidra.GhidraClassLoader" in options, "unexpected launch settings")
    return [java, *options, "-Xmx2G", "-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2",
            "-Djava.awt.headless=true", "-cp", jar]


def commands(run, tool, rust, java, binary, kind, sha, entries):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GHIDRA_", "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"))}
    env.update(TMP=str(run), TEMP=str(run), TMPDIR=str(run), XDG_CONFIG_HOME=str(run),
               XDG_CACHE_HOME=str(run), XDG_DATA_HOME=str(run), HOME=str(run), USERPROFILE=str(run))
    if windows:
        env.update(APPDATA=str(run), LOCALAPPDATA=str(run))
    stdin = run / "commands"
    if tool == "rust":
        steps = [{"kind": "info"}] + [{"kind": "function", "address": a} for a in entries]
        stdin.write_bytes(b"".join(json.dumps(dict(api_version=1, id=i, command=cmd)).encode() + b"\n"
                                   for i, cmd in enumerate(steps, 1)))
        return [rust, "--binary", binary, "--no-debug-info"], env, stdin
    for d in ("scripts", "project", "cache", "settings", "tmp"):
        (run / d).mkdir()
    shutil.copyfile(SCRIPT, run / "scripts" / SCRIPT.name)
    stdin.touch()
    private = [f"-Duser.home={run}", f"-Djava.io.tmpdir={run/'tmp'}",
               f"-Dapplication.tempdir={run/'tmp'}", f"-Dapplication.cachedir={run/'cache'}",
               f"-Dapplication.settingsdir={run/'settings'}"]
    cmd = [*java, *private, "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless",
           run / "project", "benchmark", "-import", binary, "-loader", "PeLoader" if kind == "pe" else "ElfLoader",
           "-loader-loadLibraries", "false", "-noanalysis", "-readOnly", "-max-cpu", "1",
           "-scriptPath", run / "scripts", "-postScript", SCRIPT.name, run / "output.json", sha,
           *(f"{n:x}" for n in entries), "-log", run / "headless.log", "-scriptlog", run / "script.log",
           "-deleteProject"]
    return cmd, env, stdin


def measure(run, cmd, env, stdin, sample):
    samples = []
    with stdin.open("rb") as src, (run / "stdout").open("xb") as out, (run / "stderr").open("xb") as err:
        cpu = resources.cpu_times()
        start = time.perf_counter_ns()
        deadline = time.monotonic() + 360
        with subprocess.Popen(cmd, cwd=run, env=env, stdin=src, stdout=out, stderr=err,
                              start_new_session=not windows) as child:
            try:
                with resources.win.child_job(child) if windows else contextlib.nullcontext():
                    while child.poll() is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise ValueError("360 second workload timeout")
                        try:
                            child.wait(timeout=min(PERIOD, remaining) if sample else remaining)
                        except subprocess.TimeoutExpired:
                            if sample:
                                samples.append(resources.native_sample(child.pid, "active"))
                    elapsed = (time.perf_counter_ns() - start) / 1e6
                    busy = resources.busy_percent(cpu, resources.cpu_times())
                    resources.check_exit(samples, child.pid)
            except BaseException:
                if child.poll() is None:
                    if windows:
                        child.kill()
                    else:
                        os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise
    if child.returncode or (stdin.stat().st_size == 0 and not (run / "output.json").is_file()):
        # Headless scripts may fail even with exit status zero.
        for path in (run / "stdout", run / "stderr", run / "script.log"):
            if path.is_file():
                with path.open("rb") as stream:
                    stream.seek(max(0, path.stat().st_size - 1600))
                    print(stream.read().decode(errors="replace"), file=sys.stderr)
        raise ValueError(f"workload failed or export absent (exit {child.returncode})")
    result = {"wall_ms": elapsed, "host_busy_percent": busy}
    if sample:
        require(any(len(row.ticks) >= 2 for row in samples), "no child observed in resource run")
        result["resources"] = dict(resources.peaks(samples, *resources.memory_names(windows)),
                                   samples=len(samples), max_processes=max(len(s.ticks) for s in samples),
                                   collection_ms=sum(s.end - s.start for s in samples) / 1e6)
    return result


def evidence(address, pairs, text):
    require(isinstance(text, str) and text.strip() and len(text.encode()) <= 2 << 20,
            "missing or oversized decompilation")
    require(0 < len(pairs) <= MAX_INSTRUCTIONS, "missing or excessive instructions")
    lines = []
    previous_end = 0
    for pc, data in sorted(pairs):
        require(type(pc) is int and previous_end <= pc and 1 <= len(data) <= 15
                and pc + len(data) <= 2**64,
                "overlapping, repeated or invalid x86 instruction")
        previous_end = pc + len(data)
        lines.append(f"{pc:x}:{data.hex()}\n")
    require(any(pc == address for pc, _ in pairs), "entry is not an instruction start")
    return {"address": address, "instructions": len(pairs),
            "listing_sha256": hashlib.sha256("".join(lines).encode()).hexdigest(),
            "c_sha256": hashlib.sha256(text.encode()).hexdigest(), "c_bytes": len(text.encode())}


def export_object(data):
    gate = desktop.gate
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=gate.unique_object,
                     parse_float=gate.finite_float, parse_constant=gate.finite_float)
    require(isinstance(doc, dict), "expected a JSON object")
    return doc


def rust_export(path, sha, entries, kind):
    with path.open("rb") as stream:
        def reply(i, kind):
            line = stream.readline(MAX_REPLY + 2)
            require(line.endswith(b"\n") and len(line) <= MAX_REPLY + 1, "missing or oversized API reply")
            row = export_object(line)
            require(type(row["api_version"]) is int and row["api_version"] == 1
                    and type(row["id"]) is int and row["id"] == i and "error" not in row and "result" in row
                    and row["result"]["kind"] == kind, f"failed API request {i}")
            return row["result"]

        opened = reply(1, "info")
        info = opened["info"]
        require(opened["use_debug_info"] is False and info["sha256"] == sha and info["architecture"] == "x86-64"
                and info["format"].lower() == kind, "unexpected Rust input or analysis settings")
        del opened, info
        results = []
        for i, address in enumerate(entries, 2):
            analysis = reply(i, "function")["analysis"]
            view = analysis["view"]
            require(type(view["address"]) is int and view["address"] == address
                    and view["warnings"] == [] and analysis["cache_hit"] is False
                    and analysis["graph_origin"] == analysis["decompiled_origin"] == "computed",
                    "missing, warned or cached function")
            pairs = []
            for block in view["blocks"]:
                for r in block["instructions"]:
                    require(len(pairs) < MAX_INSTRUCTIONS, "excessive instructions")
                    require(isinstance(r["bytes"], list) and 1 <= len(r["bytes"]) <= 15
                            and all(type(b) is int and 0 <= b <= 255 for b in r["bytes"]), "invalid instruction")
                    pairs.append((r["address"], bytes(r["bytes"])))
            results.append(evidence(address, pairs, analysis["text"]))
        require(not stream.read(1), "unexpected extra API reply")
    return results


def java_export(path, sha, entries):
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPLY + 1)
    require(len(raw) <= MAX_REPLY, "oversized Ghidra export")
    doc = export_object(raw)
    functions = doc.pop("functions")
    require(doc["sha256"].lower() == sha and doc["version"] == "12.2" and doc["language"] == "x86:LE:64:default"
            and len(functions) == len(entries), "unexpected Ghidra input, language, version or target count")
    results = []
    for address, row in zip(entries, functions):
        require(address == int(row["address"], 16), "wrong Ghidra function entry")
        require(0 < len(row["instructions"]) <= MAX_INSTRUCTIONS, "missing or excessive instructions")
        pairs = [(int(a, 16), bytes.fromhex(b)) for a, b in row["instructions"]]
        results.append(evidence(address, pairs, row["text"]))
    return results, doc


def compare(runs):
    by_tool = {t: [r for r in runs if r["tool"] == t] for t in TOOLS}
    rounds = len(by_tool["rust"])
    require(rounds and len(runs) == 2 * rounds == 2 * len(by_tool["ghidra"])
            and all([r["repeat"] for r in rows] == list(range(1, rounds + 1)) for rows in by_tool.values()),
            "unpaired runs")
    require(all(("resources" in r) == ("resources" in runs[0]) for r in runs), "mixed measurement modes")
    for tool, rows in by_tool.items():
        require(rows and all(row["evidence"] == rows[0]["evidence"] for row in rows),
                f"{tool}: unstable listing or pseudocode")
    def coverage(tool):
        return [(e["address"], e["instructions"], e["listing_sha256"]) for e in by_tool[tool][0]["evidence"]]
    covered = coverage("rust")
    require(covered and covered == coverage("ghidra"), "different instruction coverage, no cost comparison")
    summary = {}
    for tool, rows in by_tool.items():
        fields = {"wall_ms": [r["wall_ms"] for r in rows]}
        require(all(type(ms) in (int, float) and math.isfinite(ms) and ms > 0 for ms in fields["wall_ms"]),
                "invalid launch duration")
        fields["functions_per_second"] = [len(covered) * 1000 / ms for ms in fields["wall_ms"]]
        if "resources" in rows[0]:
            for key in resources.memory_names(windows):
                field = f"peak_{key}_kib"
                fields[field] = [r["resources"][field] for r in rows]
        summary[tool] = {"functions": len(covered), "instructions": sum(n for _, n, _ in covered)}
        for key, values in fields.items():
            median, mad = desktop.gate.median_mad(values)
            summary[tool][key] = dict(median=median, mad=mad, minimum=min(values), maximum=max(values))
    return summary


def benchmark(args):
    require((windows and platform.machine().lower() == "amd64" and sys.maxsize > 2**32)
            or (sys.platform == "linux" and platform.machine() == "x86_64"), "native x86-64 required")
    rust = args.rust.resolve(strict=True)
    java = ghidra_args(args.ghidra.resolve(strict=True), args.java)
    output = ROOT / "target/ghidra-differential"
    output.mkdir(parents=True, exist_ok=True)
    report = dict(document_type="matched_function_benchmark", schema_version=1,
                  machine=platform.platform(), cpu=platform.processor(), rust_sha256=desktop.digest(rust),
                  load_libraries=False, auto_analysis=False, debug_info=False, analysis_cpus=1,
                  compiler=desktop.fixtures.compiler() if not args.input else None,
                  java_options=java[1:-2],
                  protocol_sha256=hashlib.sha256("".join(map(desktop.digest, [
                      Path(__file__), SCRIPT, Path(resources.__file__), Path(desktop.fixtures.__file__),
                      *([Path(resources.win.__file__)] if windows else [])])).encode()).hexdigest(),
                  case="external" if args.input else args.case, repeats=args.repeats,
                  memory_period_ms=PERIOD * 1000 if args.resources else None, runs=[])
    with tempfile.TemporaryDirectory(prefix="matched-functions-") as tmp:
        root = Path(tmp)
        binary, entries, kind = stage_input(args, root)
        sha = desktop.digest(binary)
        report.update(input_sha256=sha, input_bytes=binary.stat().st_size, kind=kind, entries=entries)
        try:
            for repeat in range(1, args.repeats + 1):
                for order, tool in enumerate(TOOLS if repeat % 2 else reversed(TOOLS), 1):
                    print(f"{repeat}/{args.repeats} {tool}", file=sys.stderr)
                    with tempfile.TemporaryDirectory(dir=root) as run_dir:
                        run = Path(run_dir)
                        cmd = commands(run, tool, rust, java, binary, kind, sha, entries)
                        row = dict(tool=tool, repeat=repeat, order=order)
                        report["runs"].append(row)
                        row.update(measure(run, *cmd, args.resources))
                        require(desktop.digest(binary) == sha, "fixture changed during run")
                        if tool == "rust":
                            row["evidence"] = rust_export(run / "stdout", sha, entries, kind)
                        else:
                            row["evidence"], config = java_export(run / "output.json", sha, entries)
                            require(report.setdefault("ghidra", config) == config, "changed JVM configuration")
            require(desktop.digest(rust) == report["rust_sha256"], "Rust executable changed")
            report["summary"] = compare(report["runs"])
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
            report["failure"] = str(error)[:512]
            raise
        finally:
            with tempfile.NamedTemporaryFile(mode="w", dir=output, prefix="matched-", suffix=".json",
                                             encoding="utf-8", delete=False) as file:
                json.dump(report, file, allow_nan=False)
            print(f"Matched workload: {file.name}", file=sys.stderr)
    return report["summary"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path, required=True, help="trusted Ghidra 12.2 PUBLIC directory")
    parser.add_argument("--java", default="java", help="path to a supported JDK java executable")
    parser.add_argument("--rust", type=Path, required=True, help="trusted release ghidra-rust-headless executable")
    parser.add_argument("--repeats", type=int, choices=range(1, 21), default=3)
    parser.add_argument("--resources", action="store_true", help="separate process-tree memory run")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--case", choices=desktop.SCALE_CASES, default="sample")
    group.add_argument("--input", type=Path, help="trusted local x86-64 binary (analysis only)")
    parser.add_argument("--eight-functions", action="store_true",
                        help="include six more generated functions with --case expanded, medium, dense or large")
    parser.add_argument("--kind", choices=("elf", "pe"))
    parser.add_argument("--addresses", help="1–8 comma-separated hexadecimal function starts")
    args = parser.parse_args()
    try:
        print(json.dumps(benchmark(args), indent=2))
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Cannot compare matched functions: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
