#!/usr/bin/env python3
"""Compare cold Linux worker opens on identical generated desktop fixtures."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("benchmark-desktop.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
require = desktop.require


def child_cpu_ms():
    # Linux waits account for the reaped worker as well as bubblewrap.
    # No other subprocess is launched during this interval.
    import resource
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return 1000 * (usage.ru_utime + usage.ru_stime)


def measure(exe, binary, address):
    requests = [{"kind": "open", "path": "/input/binary"}, {"kind": "graph", "address": address},
                {"kind": "decompile", "address": address}]
    data = "".join(json.dumps({"id": i, "request": req}) + "\n" for i, req in enumerate(requests, 1))
    # Like the desktop worker, but with a writable, per-launch trace directory.
    # This benchmark never accepts an analyst's file or project.
    with tempfile.TemporaryDirectory() as traces:
        args = ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--as-pid-1", "--clearenv",
                "--setenv", "LANG", "C.UTF-8", "--setenv", "GHIDRA_RUST_PERF_DIR", "/trace",
                "--ro-bind", "/usr", "/usr"]
        for lib in (Path("/lib"), Path("/lib64")):
            if lib.is_symlink():
                require(lib.resolve().is_relative_to("/usr"), "unsupported library layout")
                args.extend(["--symlink", lib.resolve(), lib])
            elif lib.is_dir():
                args.extend(["--ro-bind", lib, lib])
        args.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", traces, "/trace",
                     "--ro-bind", exe, "/app/worker", "--ro-bind", binary, "/input/binary", "--chdir", "/",
                     "--", "/app/worker", "--analysis-worker", "--bound-worker-inputs"])
        start = child_cpu_ms()
        output = subprocess.check_output(args, input=data.encode(), timeout=30)
        cpu = child_cpu_ms() - start
        require(cpu > 0, "missing worker CPU accounting")
        replies = [json.loads(line) for line in output.splitlines()]
        require([(r["id"], r["response"]["kind"]) for r in replies] ==
                [(1, "opened"), (2, "graph"), (3, "decompiled")], "worker request failed")
        require(replies[1]["response"]["view"]["blocks"] and replies[2]["response"]["text"].strip(),
                "missing graph or pseudocode")
        paths = list(Path(traces).glob("trace-*.jsonl"))
        require(len(paths) == 1, "build both ghidra-rust executables with --features performance")
        summary = desktop.trace.summarize(paths[0])
        require(summary["process_complete"] and summary["completed_requests"] == [
            {"request": i, "certified_prefix": True, "result_error": 0} for i in (1, 2, 3)
        ], "incomplete worker trace")
        rows, _ = desktop.trace.read_trace(paths[0])
        times = {"process_tree_cpu": cpu}
        for phase in ("open", "open_engine_image", "open_language_registry"):
            matches = [r for r in rows if r["phase"] == phase and r["request"] == 1]
            if not matches and phase == "open_language_registry":
                continue
            require(len(matches) == 1, f"missing or ambiguous {phase}")
            if phase == "open_language_registry":
                require(matches[0]["value"] > 0, "language registry fell back to embedded files")
            times[phase] = matches[0]["elapsed_us"] / 1000
        # Older executables didn't distinguish the builder and load image.
        # Preserve their timing reports without assuming an ownership policy.
        payload = None
        if any(r["phase"] == "open_builder_bytes" for r in rows):
            opened = desktop.worker_open(rows, rows[0]["pid"], binary.stat().st_size)
            payload = {key: value for key, value in opened.items() if key.endswith("_bytes")}
        return hashlib.sha256(output).hexdigest(), times, payload


def compare(executables, repeats, root, case):
    binary, identity = desktop.fixture(root, case)
    expected = None
    runs = [[], []]
    payloads = {}
    for i in range(repeats + 1):
        for index in (range(2) if i % 2 else (1, 0)):
            digest, times, payload = measure(executables[index], binary, identity["branch"])
            if expected is None:
                expected = digest
            require(digest == expected, f"{case}: Open, Graph or Decompile replies differ")
            require(payloads.setdefault(index, payload) == payload, f"{case}: unstable image ownership")
            if i:
                runs[index].append(times)
    require(desktop.digest(binary) == identity["input_sha256"], "fixture changed")
    return {"input": identity, "replies_sha256": expected, "runs_ms": runs,
            "worker_image_payloads": [payloads[0], payloads[1]],
            "medians_ms": [{key: statistics.median(r[key] for r in group) for key in group[0]}
                           for group in runs]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--repeats", type=int, choices=range(1, 31), default=10)
    parser.add_argument("--large", action="store_true", help="also measure a 32 MiB mapped payload")
    args = parser.parse_args()
    exes = [args.reference.resolve(strict=True), args.candidate.resolve(strict=True)]
    hashes = list(map(desktop.digest, exes))
    with tempfile.TemporaryDirectory() as tmp:
        names = desktop.LARGE_CASES if args.large else desktop.CASES
        cases = {case: compare(exes, args.repeats, Path(tmp), case) for case in names}
    require(hashes == list(map(desktop.digest, exes)), "executables changed")
    print(json.dumps({"order": ["reference", "candidate"], "executable_sha256": hashes, "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
