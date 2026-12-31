#!/usr/bin/env python3
"""Compare cold native worker opens on identical generated desktop fixtures."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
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


def client_times(records, pid):
    """Join host dispatch to the validated reader event, before poll latency."""
    desktop.check_trace(records, pid)
    launch, spawn = desktop.worker_start(records)
    worker = launch["value"]
    result = {"worker_start": launch["elapsed_us"] / 1000, "worker_spawn": spawn["elapsed_us"] / 1000}
    previous = launch["start_us"] + launch["elapsed_us"]
    sent = [r for r in records if r["phase"] == "request_send"]
    replies = [r for r in records if r["phase"] == "reply_reader_validation"]
    require(len(sent) == len(replies) == 3, "unexpected worker exchange count")
    for i, name in enumerate(("open", "graph", "decompile"), 1):
        markers = [r for r in records if r["phase"] == name]
        require(len(markers) == 1, f"missing or ambiguous {name} request")
        start, reply = markers[0], replies[i - 1]
        require(start["request"] == sent[i - 1]["request"] == reply["request"] == i
                and reply["peer"] == worker and previous <= start["start_us"] <= reply["start_us"],
                f"invalid {name} timing or worker identity")
        previous = reply["start_us"] + reply["elapsed_us"]
        result[f"{name}_to_reader"] = (previous - start["start_us"]) / 1000
    return worker, result


def open_details(worker, client):
    """Attribute the one published Windows Open without mixing process clocks."""
    def one(rows, phase):
        found = [r for r in rows if r["phase"] == phase and r["request"] == 1]
        require(len(found) == 1, f"missing or ambiguous Open phase {phase}")
        return found[0]

    stages = ("open_read", "open_metadata_hash", "open_pe_parse", "inventory_rebuild", "open_symbol_names",
              "reply_encode", "reply_write_flush")
    marks = {key: one(worker, key) for key in stages}
    marks["reply_parse"] = one(client, "reply_parse")
    # The worker marks the JSON payload. The client reads the delimiter too.
    require(0 < marks["reply_encode"]["value"] == marks["reply_parse"]["value"] - 1,
            "Open frame lengths disagree")
    return {key: row["elapsed_us"] / 1000 for key, row in marks.items()}


def measure_client(client, exe, binary, address):
    # The native driver owns the normal WorkerClient and holds the input
    # descriptor until after termination. Never launch a bare Windows worker.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GHIDRA_RUST_")}
        env.update(GHIDRA_RUST_PERF_DIR=tmp, TEMP=tmp, TMP=tmp, TMPDIR=tmp)
        before = desktop.resources.cpu_times()
        with subprocess.Popen([client, exe, binary, f"{address:x}"], env=env, cwd=root,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as child:
            try:
                out, _ = child.communicate(timeout=110)
            except BaseException:
                if child.poll() is None:
                    child.kill()
                child.wait()
                raise
        load = desktop.resources.busy_percent(before, desktop.resources.cpu_times())
        require(child.returncode == 0 and re.fullmatch(rb"[a-f0-9]{64}\r?\n", out),
                "production client failed or returned an invalid reply digest")
        records, partial = desktop.process_trace(root, child.pid)
        require(not partial, "truncated client trace")
        pid, times = client_times(records, child.pid)
        payload = None
        if desktop.WINDOWS:
            worker, _ = desktop.process_trace(root, pid)
            opened = desktop.worker_open(worker, pid, binary.stat().st_size)
            payload = {key: value for key, value in opened.items() if key.endswith("_bytes")}
            times.update(open_details(worker, records))
            times.update(open=opened["open_ms"], open_engine_image=opened["engine_ms"],
                         open_language_registry=opened["registry_ms"],
                         open_engine_and_registry=opened["engine_ms"] + opened["registry_ms"],
                         open_snapshot_copy=opened["copy_ms"])
        return out.strip().decode(), times, payload, load


def compare(executables, repeats, root, case, client=None, compat_client=None, *, pair_clients=False):
    if pair_clients:
        require(client and compat_client and executables[0] == executables[1],
                "client comparison needs both drivers and one fixed worker")
    binary, identity = desktop.fixture(root, case)
    expected = None
    runs = [[], []]
    payloads = {}
    loads = [[], []]
    for i in range(repeats + 1):
        for index in (range(2) if i % 2 else (1, 0)):
            if client:
                driver = compat_client if pair_clients and index == 0 else client
                digest, times, payload, load = measure_client(driver, executables[index], binary, identity["branch"])
                if i:
                    loads[index].append(load)
            else:
                digest, times, payload = measure(executables[index], binary, identity["branch"])
            if expected is None:
                expected = digest
            require(digest == expected, f"{case}: Open, Graph or Decompile replies differ")
            require(payloads.setdefault(index, payload) == payload, f"{case}: unstable image ownership")
            if i:
                runs[index].append(times)
    compatibility = []
    if compat_client and not pair_clients:
        # Opened includes the file identity and path. Recreating an identical
        # executable in another directory would invalidate this comparison.
        for exe in executables:
            digest, _, payload, _ = measure_client(compat_client, exe, binary, identity["branch"])
            require(digest == expected, f"{case}: compatibility client replies differ")
            compatibility.append(dict(replies_sha256=digest, worker_image_payloads=payload))
    require(desktop.digest(binary) == identity["input_sha256"], "fixture changed")
    return {"input": identity, "replies_sha256": expected, "runs_ms": runs,
            "compatibility": compatibility,
            "host_busy_percent": loads if client else None,
            "worker_image_payloads": [payloads[0], payloads[1]],
            "mad_ms": [{k: desktop.gate.median_mad([r[k] for r in group])[1] for k in group[0]}
                       for group in runs],
            "medians_ms": [{key: statistics.median(r[key] for r in group) for key in group[0]}
                           for group in runs]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--repeats", type=int, choices=range(1, 31), default=10)
    parser.add_argument("--large", action="store_true", help="also measure a 32 MiB mapped payload")
    parser.add_argument("--scale", action="store_true", help="include sparse and dense 8 MiB and sparse 32 MiB payloads")
    parser.add_argument("--client", type=Path, help="trusted worker-profile example, required on Windows")
    parser.add_argument("--compat-client", type=Path,
                        help="also check both workers with a second trusted client on the same file")
    parser.add_argument("--pair-clients", action="store_true",
                        help="time --compat-client against --client with the same worker in both positions")
    args = parser.parse_args()
    desktop.require_native_platform()
    if not args.client and sys.platform != "linux":
        parser.error("use --client with a trusted worker-profile build on Windows")
    if args.compat_client and not args.client:
        parser.error("--compat-client requires --client")
    client = args.client.resolve(strict=True) if args.client else None
    compat = args.compat_client.resolve(strict=True) if args.compat_client else None
    driver_hash = desktop.digest(client) if client else None
    compat_hash = desktop.digest(compat) if compat else None
    exes = [args.reference.resolve(strict=True), args.candidate.resolve(strict=True)]
    hashes = list(map(desktop.digest, exes))
    if args.pair_clients and (not compat or compat_hash == driver_hash or exes[0] != exes[1]):
        parser.error("--pair-clients needs two different trusted clients and one fixed worker")
    with tempfile.TemporaryDirectory() as tmp:
        names = desktop.SCALE_CASES if args.scale else desktop.LARGE_CASES if args.large else desktop.CASES
        cases = {case: compare(exes, args.repeats, Path(tmp), case, client, compat,
                               pair_clients=args.pair_clients) for case in names}
    require(hashes == list(map(desktop.digest, exes)), "executables changed")
    require(not client or desktop.digest(client) == driver_hash, "client changed")
    require(not compat or desktop.digest(compat) == compat_hash, "compatibility client changed")
    order = ["compatibility_client", "client"] if args.pair_clients else ["reference", "candidate"]
    print(json.dumps({"order": order, "executable_sha256": hashes,
                      "client_sha256": driver_hash, "compatibility_client_sha256": compat_hash,
                      "host": desktop.host(), "cases": cases}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Cannot profile worker: {error}")
