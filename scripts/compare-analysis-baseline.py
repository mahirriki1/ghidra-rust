#!/usr/bin/env python3
"""Check two Linux analysis_baseline reports. Exit 0 pass, 1 regression, 2 invalid."""

import argparse
import json
import math
from pathlib import Path
import re
import statistics
import sys


# Minimum relative and absolute median increases, in each metric's native unit.
# Requests include a 1 ms poll sleep. Don't gate on sub-tick differences.
REQUEST = (0.20, 2.0)
MEMORY = (0.10, 4096)  # KiB
LIMITS = {
    "through_decompile_ms": (0.15, 5.0),
    "spawn_ms": REQUEST,
    "open_ms": REQUEST,
    "discover_ms": REQUEST,
    "graph_ms": REQUEST,
    "decompile_ms": REQUEST,
    "B_graph_miss_ms": REQUEST,
    "B_decompile_miss_ms": REQUEST,
    "shutdown_ms": REQUEST,
    "cached_visits.p95_lookup_adoption_ms": (0.25, 0.001),
    "cached_visits.charged_bytes": (0.10, 4096),
    "observed_peak_sum_rss_kib": MEMORY,
    "observed_peak_sum_pss_kib": MEMORY,
    "cache_retained_memory.pss_kib": MEMORY,
    "client_after_close.pss_kib": MEMORY,
}
CONTEXT = (
    "platform", "kernel", "cpu_model", "logical_cpus_available", "rustc", "gcc",
    "engine_fingerprint", "sample_interval_ms", "harness_sha256", "build_flags_sha256",
    "tree_source", "measurement_mode", "repeats", "fixtures",
)
IDENTITY = ("input_sha256", "input_bytes", "function_address", "B_function_address",
            "cached_visits.visits", "cached_visits.budget_bytes")
EVIDENCE = (
    "known_functions", "confirmed_calls", "analysis_partial", "graph_blocks",
    "pseudocode_bytes", "semantic_ranges", "discovery_sha256", "A_result_sha256",
    "B_result_sha256",
)
MAX_BYTES = 4 * 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def field(obj, name):
    for part in name.split("."):
        require(isinstance(obj, dict) and part in obj, f"missing {name}")
        obj = obj[part]
    if name.endswith("_sha256"):
        require(isinstance(obj, str) and re.fullmatch("[0-9a-f]{64}", obj), f"invalid {name}")
    elif name.endswith("_address"):
        require(isinstance(obj, str) and re.fullmatch("0x[0-9a-f]{1,16}", obj), f"invalid {name}")
    elif name.endswith("_ms") and name != "sample_interval_ms":
        # Durations come from a nanosecond clock. Reject tiny nonzero values
        # that cannot be measured and could overflow a percentage change.
        require(type(obj) in (int, float) and (obj == 0 or 1e-6 <= obj <= 2**53),
                f"invalid {name}")
    elif name in ("analysis_partial", "worktree_dirty"):
        require(type(obj) is bool, f"invalid {name}")
    elif name in ("platform", "kernel", "cpu_model", "rustc", "gcc", "engine_fingerprint"):
        require(isinstance(obj, str) and obj.strip(), f"invalid {name}")
    elif name == "measurement_mode":
        require(obj in ("latency", "memory"), "unknown measurement mode")
    elif name == "tree_source":
        require(obj in ("task_children", "parent_ids"), "unknown process-tree source")
    elif name == "fixtures":
        require(isinstance(obj, list) and 1 <= len(obj) <= 64, "invalid fixture list")
        for fixture in obj:
            require(isinstance(fixture, str) and re.fullmatch("[A-Za-z0-9_-]{1,64}", fixture),
                    "invalid fixture name")
        require(len(set(obj)) == len(obj), "duplicate fixture")
    else:
        require(type(obj) is int and 0 <= obj <= 2**53, f"invalid {name}")
    return obj


def read_report(path):
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "report exceeds 4 MiB")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_float=finite_float, parse_constant=finite_float)
    require(isinstance(doc, dict) and doc.get("document_type") == "linux_analysis_baseline"
            and field(doc, "schema_version") == 1, "expected a version 1 Linux analysis baseline")
    context = {name: field(doc, name) for name in CONTEXT}
    require(context["platform"] == "x86_64" and context["logical_cpus_available"] > 0
            and context["sample_interval_ms"] > 0, "invalid measurement context")
    repeats = context["repeats"]
    require(3 <= repeats <= 20, "comparison requires 3 to 20 repetitions")
    commit = doc.get("git_commit")
    require(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit), "invalid git_commit")
    build = {"git_commit": commit, "worktree_dirty": field(doc, "worktree_dirty"),
             "worker_executable_sha256": field(doc, "worker_executable_sha256"),
             "sampler_executable_sha256": field(doc, "sampler_executable_sha256")}
    runs = doc.get("runs")
    fixtures = context["fixtures"]
    require(isinstance(runs, list) and len(runs) == len(fixtures) * repeats,
            "incomplete fixture or repetition set")
    groups = {fixture: [] for fixture in fixtures}
    sample_costs = []
    # The allocator persists across runs, so require the original execution order too.
    for index, row in enumerate(runs):
        fixture = fixtures[index % len(fixtures)]
        repeat = index // len(fixtures) + 1
        require(isinstance(row, dict) and row.get("fixture") == fixture
                and field(row, "repeat") == repeat, f"expected {fixture} repetition {repeat}")
        try:
            values = {key: field(row, key) for key in (*IDENTITY, *EVIDENCE, *LIMITS)}
            require(values["input_bytes"] and values["cached_visits.visits"]
                    and values["cached_visits.budget_bytes"], "empty workload")
            require(2 <= field(row, "cache_retained_memory.processes") <= field(row, "max_processes")
                    and field(row, "memory_samples") > 0
                    and field(row, "client_after_close.processes") == 1
                    and 0 < values["cache_retained_memory.pss_kib"] <= values["observed_peak_sum_pss_kib"]
                    and values["observed_peak_sum_pss_kib"] <= values["observed_peak_sum_rss_kib"]
                    and values["client_after_close.pss_kib"] > 0, "incomplete memory samples")
            require(field(row, "cached_visits.worker_requests_on_hits") == 0,
                    "cache hit sent worker requests")
            sample_costs.append(field(row, "sampling_ms") / row["memory_samples"])
            groups[fixture].append(values)
        except ValueError as error:
            raise ValueError(f"{fixture} repetition {repeat}: {error}") from None
    # The cost of walking /proc can change with machine load and visible PIDs.
    # This includes snapshots outside the timed interval. Never subtract it.
    build["median_sample_cost_ms"] = statistics.median(sample_costs)
    return context, build, groups


def load(path):
    try:
        return read_report(path)
    except (ValueError, OSError, RecursionError, OverflowError) as error:
        raise ValueError(f"{path}: {error}") from None


def median_mad(samples):
    center = statistics.median(samples)
    return center, statistics.median(abs(value - center) for value in samples)


def compare_metric(baseline, candidate, relative, floor):
    old, mad = median_mad(baseline)
    value, new_mad = median_mad(candidate)
    limit = old + max(old * relative, floor, 3 * mad)
    # A short burst of contention can move the median without consistently
    # separating the two sets. Count all pairs, not just matching round IDs.
    higher = sum(new > ref for new in candidate for ref in baseline)
    pairs = len(baseline) * len(candidate)
    separated = higher * 10 >= pairs * 9
    return {
        "baseline": old, "candidate": value, "baseline_mad": mad,
        "candidate_mad": new_mad, "limit": limit, "higher_pair_fraction": higher / pairs,
        "regression": value > limit and separated,
        "noisy_increase": value > limit and not separated,
        "change_percent": (value - old) / old * 100 if old else None,
    }


def compare(reference, candidate):
    context, before, baseline = load(reference)
    other, after, current = load(candidate)
    for key in CONTEXT:
        require(context[key] == other[key], f"incompatible {key}")
    results = []
    failures = 0
    for fixture, rows in baseline.items():
        new = current[fixture]
        for key in IDENTITY:
            require(all(row[key] == rows[0][key] for row in rows + new),
                    f"{fixture}: incompatible {key}")
        differences = {}
        for key in EVIDENCE:
            original = rows[0][key]
            require(all(row[key] == original for row in rows),
                    f"{fixture}: unstable reference {key}")
            changed = [i for i, row in enumerate(new, 1) if row[key] != original]
            if changed:
                differences[key] = changed
        metrics = {
            key: compare_metric([row[key] for row in rows], [row[key] for row in new], *limits)
            for key, limits in LIMITS.items()
        }
        failed = bool(differences) or any(m["regression"] for m in metrics.values())
        failures += failed
        results.append({"fixture": fixture, "input_sha256": rows[0]["input_sha256"],
                        "baseline_analysis_partial": rows[0]["analysis_partial"],
                        "output_changes": differences, "metrics": metrics})
    return {"schema_version": 1, "status": "failed" if failures else "passed",
            "baseline": before, "candidate": after, "context": context,
            "failed_fixtures": failures, "results": results}


def table(report):
    def revision(build):
        return build["git_commit"][:12] + (" (dirty)" if build["worktree_dirty"] else "")

    print(f"{revision(report['baseline'])} -> {revision(report['candidate'])}"
          f" | {report['context']['measurement_mode']} | {report['context']['repeats']} runs per fixture | medians")
    print(f"Memory sampling cost (ms per snapshot)  {report['baseline']['median_sample_cost_ms']:.3f}"
          f" -> {report['candidate']['median_sample_cost_ms']:.3f}")
    partial = [row["fixture"] for row in report["results"] if row["baseline_analysis_partial"]]
    if partial:
        print("Reference discovery reported partial results for " + ", ".join(partial))
    print(f"{'Fixture':<24}  {'Through decompile (ms)':>23}  {'Peak PSS (KiB)':>19}  Result")
    for row in report["results"]:
        metrics = row["metrics"]
        timing = metrics["through_decompile_ms"]
        memory = metrics["observed_peak_sum_pss_kib"]
        changes = row["output_changes"]
        slower = [key for key, values in metrics.items() if values["regression"]]
        print(f"{row['fixture']:<24}  {timing['baseline']:>9.2f} -> {timing['candidate']:>10.2f}"
              f"  {memory['baseline']:>7.0f} -> {memory['candidate']:>8.0f}"
              f"  {'FAIL' if changes or slower else 'pass'}")
        for key, indices in changes.items():
            print(f"  {key} changed in repetitions {indices}")
        for key in slower:
            m = metrics[key]
            print(f"  {key} {m['baseline']:.6g} -> {m['candidate']:.6g} (limit {m['limit']:.6g})")
        for key, m in metrics.items():
            if m["noisy_increase"]:
                print(f"  noisy increase in {key} {m['baseline']:.6g} -> {m['candidate']:.6g}"
                      f" ({m['higher_pair_fraction']:.1%} of pairs higher)")
    print(f"{report['status'].upper()} | {report['failed_fixtures']} failed fixtures")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--format", choices=("json", "table"), default="table")
    args = parser.parse_args()
    try:
        report = compare(args.baseline, args.candidate)
    except ValueError as error:
        print(f"Cannot compare analysis baselines: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        table(report)
    return int(report["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
