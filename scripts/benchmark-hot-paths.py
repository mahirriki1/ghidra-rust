#!/usr/bin/env python3
"""Alternate two trusted staged builds on the same checked workloads."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("benchmark-desktop.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
require = desktop.require

BYTE_WORK = ("literal", "wildcard", "folded", "worker_bytes", "common_literal", "common_wildcard", "dense_literal")
WORK = {**dict.fromkeys(BYTE_WORK, 8 << 20),
        "inventory_validation": 262144, "reference_index": 16384, "reference_mixed": 16384,
        "filter_first": 262144, "filter_hex": 262144, "filter_hex_next": 262144,
        "cache_evict": 4096, "cache_rejected": 4096, "cache_fill": 2048, "cache_saves": 128,
        "cache_steady": 512, "cache_hits": 8192}


def staged(path):
    exe, meta = desktop.staged(path)
    probe = exe.with_name("hot-paths.exe" if desktop.WINDOWS else "hot-paths")
    client = exe.with_name("worker-profile.exe" if desktop.WINDOWS else "worker-profile")
    info = exe.with_name("hot-paths.json")
    require(info.stat().st_size < 1024, "oversized probe metadata")
    evidence = json.loads(info.read_bytes(), object_pairs_hook=desktop.gate.unique_object)
    require(isinstance(evidence, dict) and isinstance(evidence.get("original_scenario_sha256"), str)
            and re.fullmatch("[a-f0-9]{64}", evidence["original_scenario_sha256"]), "invalid original test digest")
    require(evidence == dict(test_sha256=desktop.digest(probe), desktop_sha256=meta["executable_sha256"],
                             client_sha256=desktop.digest(client),
                             original_scenario_sha256=evidence["original_scenario_sha256"],
                             scenario_sha256=desktop.digest(desktop.ROOT / desktop.PROBES)),
            "staged probe, worker or workload changed")
    return exe, probe, {**meta, **evidence}


def parse(output):
    elapsed = {}
    for key, units, ns in re.findall(r"hot_path (\w+) (\d+) (\d+)", output):
        require(key not in elapsed and WORK.get(key) == int(units) and int(ns) > 0,
                "unexpected, repeated or invalid timed work")
        elapsed[key] = int(ns) / 1e6
    require(elapsed.keys() == WORK.keys(), "incomplete workload")
    counts = re.findall(r"cache_survivors (\d+)", output)
    require(len(counts) == 1 and 1 <= int(counts[0]) <= WORK["cache_rejected"], "invalid cache evidence")
    sizes = re.findall(r"index_capacity (\w+) (\d+)", output)
    require(sorted(k for k, _ in sizes) == ["mixed", "ordered"]
            and all(int(size) >= 2 * 8 * WORK["reference_index"] for _, size in sizes), "invalid row capacity")
    throughput = {key: (WORK[key] / 2**20) * 1000 / elapsed[key] for key in BYTE_WORK}
    return {"milliseconds": elapsed, "mib_per_second": throughput, "cache_survivors": int(counts[0]),
            "index_capacity_bytes": {k: int(size) for k, size in sizes}}


def compare(pair, repeats):
    desktop.require_native_platform()
    require(3 <= repeats <= 20, "use 3–20 measured pairs")
    builds = [staged(path) for path in pair]
    for key in ("rustc", "build_flags_sha256"):
        require(builds[0][2][key] == builds[1][2][key], f"incompatible {key}")
    results = [[], []]
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        binary, identity = desktop.fixture(folder, "medium")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GHIDRA_RUST_")}
        env.update(GHIDRA_RUST_HOT_BINARY=str(binary), RUST_TEST_THREADS="1", TEMP=tmp, TMP=tmp, TMPDIR=tmp)
        for i in range(repeats + 1):
            for position, index in enumerate((0, 1) if i % 2 else (1, 0), 1):
                exe, probe, _ = builds[index]
                env["GHIDRA_RUST_HOT_WORKER"] = str(exe)
                before = desktop.resources.cpu_times()
                text = subprocess.check_output([probe, "app::tests::performance::hot_path_", "--ignored",
                                                "--nocapture", "--test-threads=1"], env=env, text=True,
                                               cwd=folder, timeout=120)
                load = desktop.resources.busy_percent(before, desktop.resources.cpu_times())
                result = parse(text)
                if i:
                    results[index].append(dict(result, order=position, host_busy_percent=load))
        require(desktop.digest(binary) == identity["input_sha256"], "fixture changed")
    for index, path in enumerate(pair):
        require(staged(path) == builds[index], "build changed")
        require(len({r["cache_survivors"] for r in results[index]}) == 1, "unstable cache behavior")
        require(all(r["index_capacity_bytes"] == results[index][0]["index_capacity_bytes"]
                    for r in results[index]), "unstable row capacity")
    checks = {}
    for key in WORK:
        old, new = ([r["milliseconds"][key] for r in rows] for rows in results)
        checks[key] = desktop.gate.compare_metric(old, new, 0.20, 0.1)
    failed = (results[1][0]["cache_survivors"] < results[0][0]["cache_survivors"]
              or any(results[1][0]["index_capacity_bytes"][k] > results[0][0]["index_capacity_bytes"][k]
                     for k in ("ordered", "mixed"))
              or any(m["regression"] for m in checks.values()))
    return dict(host=desktop.host(), builds=[b[2] for b in builds], input=identity, runs=results, units=WORK,
                comparisons_ms=checks, status="failed" if failed else "passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", nargs=2, type=Path, help="trusted --stage-build directories with --with-hot-paths")
    parser.add_argument("--repeats", type=int, default=9)
    args = parser.parse_args()
    try:
        report = compare(args.pair, args.repeats)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print(f"Cannot benchmark hot paths: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, allow_nan=False))
    return int(report["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
