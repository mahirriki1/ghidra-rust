#!/usr/bin/env python3
"""Record native Linux desktop baselines or compare two saved desktop reports."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
CASES = ("sample", "expanded")
FRAMES = 60
FRAME_BUDGET_MS = 1000 / 60
TIMEOUT = 90
# Relative allowance and minimum increase in milliseconds (or bytes).
LIMITS = {
    "startup_ms": (0.15, 15),
    "listing_ms": (0.15, 25),
    "first_code_ms": (0.15, 25),
    "initial_open_ms": (0.20, 15),
    "cached_ms": (0.20, 3),
    "analysis_ms": (0.20, 25),
    "text_ms": (0.20, 10),
    "memory_ms": (0.20, 10),
    "save_ms": (0.20, 10),
    "reopen_ms": (0.15, 20),
    "reopen_open_ms": (0.20, 15),
    "project_bytes": (0.10, 16384),
}
# Recompute from raw measurements on every comparison, including old reports.
DERIVED_LIMITS = {
    "listing_to_code_ms": (0.25, FRAME_BUDGET_MS),
    "frame_ui_p95_ms": (0.25, 1),
    "frame_interval_p95_ms": (0.20, 3),
    "frame_ui_max_ms": (0.25, 5),
    "frame_interval_max_ms": (0.25, FRAME_BUDGET_MS),
}
# Aspirational budgets are independent of the same-machine regression check.
TARGETS = {"startup_ms": 500, "listing_ms": 250, "cached_ms": 16, "text_ms": 100, "idle_cpu_percent": 1,
           "memory_ms": 100, "reopen_ms": 1000, "frame_interval_p95_ms": FRAME_BUDGET_MS}


def sibling(name):
    # -I excludes the script directory. Load only the named repository helpers.
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = sibling("compare-analysis-baseline")
trace = sibling("summarize-analysis-trace")
resources = sibling("desktop-resources")
require, field = gate.require, gate.field


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def build():
    # Keep the instrumented executable away from normal release artifacts.
    output = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target/desktop-baseline/build")).resolve()
    lines = command("cargo", "+1.98.1", "build", "--release", "--locked", "--bin", "ghidra-rust",
                    "--features", "capture,performance", "--target-dir", output,
                    "--message-format=json-render-diagnostics")
    artifacts = [r for r in map(json.loads, lines.splitlines()) if r.get("executable")
                 and r.get("target", {}).get("name") == "ghidra-rust"]
    require(len(artifacts) == 1 and sorted(artifacts[0]["features"]) == ["capture", "performance"]
            and not artifacts[0]["profile"]["debug_assertions"], "expected release capture,performance build")
    return Path(artifacts[0]["executable"]), artifacts[0]["profile"]


def fixture(directory, name):
    work = directory / name
    work.mkdir()
    source = (ROOT / "tests/fixtures/sample.c").read_bytes()
    if name == "expanded":
        # Use mapped bytes, not padding outside the memory search domain.
        source += b"\nconst unsigned char payload[2097152] = {1, [2097151] = 2};\n"
        source += "".join(f"int extra_{i:04}(void) {{ return {i}; }}\n" for i in range(1024)).encode()
    (work / "fixture.c").write_bytes(source)
    binary = work / "fixture"
    subprocess.run(["gcc", "-g", "-O0", "-fno-pie", "-no-pie", "-fno-inline",
                    f"-ffile-prefix-map={work}=/fixtures", "fixture.c", "-o", binary],
                   cwd=work, check=True)
    symbols = {fields[2]: int(fields[0], 16) for fields in
               (line.split() for line in command("nm", "--defined-only", binary).splitlines())
               if len(fields) == 3}
    return binary, {"input_sha256": digest(binary), "input_bytes": binary.stat().st_size,
                    "branch": symbols["branch_loop"], "marker": symbols["search_wildcard_marker"]}


def open_costs(records, start, end, *, reopening):
    # A new worker reuses request IDs. Restrict the join to the corresponding
    # launch or reopen interval and require a unique terminal adoption.
    window = [r for r in records if start <= r["start_us"] <= end]
    launches = [r for r in window if r["phase"] == "worker_start"]
    requests = [r for r in window if r["phase"] == "open"]
    require(len(launches) == len(requests) == 1, "expected one worker launch and Open")
    request = requests[0]
    replies = [r for r in window if r["phase"] == "gui_reply_adoption"
               and r["request"] == request["request"]]
    require(len(replies) == 1, "missing or ambiguous Open adoption")
    adopted = replies[0]["start_us"] + replies[0]["elapsed_us"]
    require(launches[0]["start_us"] <= request["start_us"] <= replies[0]["start_us"]
            and adopted <= end, "invalid Open timing")
    elapsed = (adopted - request["start_us"]) / 1000
    if not reopening:
        return {"initial_open_ms": elapsed}
    require(not any(r["phase"] in ("graph", "prepare_decompile", "decompile") for r in window),
            "saved view was recomputed on reopen")
    return {"reopen_before_open_ms": (request["start_us"] - start) / 1000,
            "reopen_open_ms": elapsed, "reopen_after_open_ms": (end - adopted) / 1000}


def measure_trace(records, pid, started_ns, ended_ns):
    require(records and records[0]["phase"] == "trace_started"
            and records[-1]["phase"] == "trace_health" and records[-1]["value"] == len(records) - 1
            and all(r["pid"] == pid and not r["dropped"] and r.get("panicking") is False
                    and r["phase"] != "trace_limit_reached" for r in records),
            "incomplete, mixed, panicking or dropped desktop trace")
    expected = ["first", "listing", "code", "cached_begin", "cached_end",
                "text_begin", "text_end", "memory_begin", "memory_end",
                "save_begin", "save_end", "project_bytes", "reopen_begin", "reopen_end", "verified"]
    markers = {}
    active = []
    analyzing = []
    ui_us = 0
    for record in records:
        phase = record["phase"]
        if phase == "gui_frame_cpu":
            ui_us += record["elapsed_us"]
        elif phase == "desktop_active":
            require(list(markers) == expected[:5], "active frame outside workload")
            active.append((record["value"], record["start_us"], ui_us))
            ui_us = 0
        elif phase == "desktop_analyzing":
            require(record["value"] == len(active) - 1, "unmatched analysis frame")
            analyzing.append(record["value"])
        elif phase.startswith("desktop_"):
            key = phase[len("desktop_"):]
            require(key not in markers, f"duplicate {key}")
            markers[key] = record
    require(list(markers) == expected and markers["verified"]["value"] == 1,
            "desktop did not complete the scenario in order")
    require(markers["text_end"]["value"] == 1 and markers["memory_end"]["value"] == 2,
            "incorrect search result counts")
    times = {key: r["start_us"] for key, r in markers.items()}
    require(list(times.values()) == sorted(times.values()), "out-of-order desktop timestamps")
    cached = [r for r in records if times["cached_begin"] <= r["start_us"] < times["cached_end"]]
    adoption = [r for r in cached if r["phase"] == "function_result_lookup_adoption"]
    require(markers["cached_begin"]["value"] == markers["cached_end"]["value"] > 0
            and [r["value"] for r in cached if r["phase"] == "function_result_lookup"] == [2]
            and len(adoption) == 1 and adoption[0]["start_us"] + adoption[0]["elapsed_us"] <= times["cached_end"]
            and not any(r["phase"] in ("graph", "prepare_decompile", "decompile") for r in cached),
            "cached navigation did not reuse both results")
    require(len(active) == FRAMES + 1 and times["cached_end"] <= active[0][1] < active[-1][1] <= times["text_begin"]
            and analyzing and analyzing == list(range(len(analyzing))), "incomplete active frame series")
    analysis = [r for r in records if r["phase"] in ("strings", "crypto")
                or r["phase"].startswith("discovery_action_")]
    require([r["phase"] for r in analysis] == ["strings", "discovery_action_begin", "discovery_action_adopted"]
            and analysis[1]["value"] == analysis[2]["value"]
            and active[0][1] <= analysis[0]["start_us"] <= analysis[1]["start_us"]
            <= analysis[2]["start_us"] <= times["text_begin"], "interrupted or changed automatic analysis")
    samples = []
    for old, new in zip(active, active[1:]):
        require(new[0] == old[0] + 1, "missing active frame")
        samples.append([new[1] - old[1], new[2]])
    first = markers["first"]["value"]
    require(started_ns < first <= ended_ns, "desktop clock differs from launch clock")
    startup = (first - started_ns) / 1e6
    result = {
        "startup_ms": startup,
        "listing_ms": startup + (times["listing"] - times["first"]) / 1000,
        "first_code_ms": startup + (times["code"] - times["first"]) / 1000,
        "cached_adoption_ms": adoption[0]["elapsed_us"] / 1000,
        "analysis_ms": (analysis[2]["start_us"] - active[0][1]) / 1000,
        "project_bytes": markers["project_bytes"]["value"],
        "frames_us": samples, "analysis_frames": min(len(analyzing), FRAMES),
    }
    for phase in ("cached", "text", "memory", "save", "reopen"):
        result[phase + "_ms"] = (times[phase + "_end"] - times[phase + "_begin"]) / 1000
    result.update(open_costs(records, 0, times["listing"], reopening=False))
    result.update(open_costs(records, times["reopen_begin"], times["reopen_end"], reopening=True))
    return result


def run_desktop(executable, binary, identity, directory, *, sample_resources=False):
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        root = Path(temporary)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GHIDRA_RUST_")}
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("WAYLAND_SOCKET", None)
        env.update(GHIDRA_RUST_BENCH_DESKTOP=identity["input_sha256"], GHIDRA_RUST_PERF_DIR=temporary,
                   XDG_DATA_HOME=temporary, XDG_CONFIG_HOME=temporary, TMPDIR=temporary,
                   XDG_CACHE_HOME=str(directory / "cache"))
        if sample_resources:
            env["GHIDRA_RUST_BENCH_RESOURCES"] = "1"
        start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        with subprocess.Popen([executable, binary], env=env, cwd=root, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                if sample_resources:
                    out, err, samples = resources.observe(child, TIMEOUT)
                else:
                    out, err = child.communicate(timeout=TIMEOUT)
            except BaseException:
                # A failed /proc read must also stop the isolated scenario.
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.communicate()
                raise
        end = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        require(child.returncode == 0, f"desktop exited {child.returncode}: {err[-2000:].decode(errors='replace')}")
        result = json.loads(out)
        files = list(root.glob("trace-*.jsonl"))
        require(len(files) == 1, "expected exactly one desktop trace")
        records, partial = trace.read_trace(files[0])
        require(not partial, "truncated desktop trace")
        result.update(measure_trace(records, child.pid, start, end))
        if sample_resources:
            result["resources"] = resources.summarize(samples, records, child.pid)
        require(digest(binary) == identity["input_sha256"], "fixture changed during measurement")
        return result


def p95_ms(values):
    return sorted(values)[(95 * len(values) + 99) // 100 - 1] / 1000


def frame_metrics(samples):
    require(isinstance(samples, list) and len(samples) == FRAMES, "wrong active frame count")
    for pair in samples:
        require(isinstance(pair, list) and len(pair) == 2
                and all(type(v) is int and 0 < v < TIMEOUT * 1_000_000 for v in pair)
                and pair[1] <= pair[0], "invalid frame interval or UI duration")
    intervals, ui = zip(*samples)
    return {"frame_interval_p95_ms": p95_ms(intervals), "frame_ui_p95_ms": p95_ms(ui),
            "frame_interval_max_ms": max(intervals) / 1000, "frame_ui_max_ms": max(ui) / 1000}


def slowest_interval(rows):
    # Keep the corresponding UI duration. The longest UI callback can be
    # in a different interval from the longest wait between UI passes.
    frames = ((pair, row, i) for row in rows for i, pair in enumerate(row["frames_us"]))
    (interval, ui), row, index = max(frames, key=lambda frame: frame[0][0])
    return {"repeat": row["repeat"], "interval": index + 1,
            "during_analysis": index < row["analysis_frames"],
            "interval_ms": interval / 1000, "ui_ms": ui / 1000}


def resource_metrics(data, sampler):
    memory = {key: field(data, key) for key in resources.LIMITS if key.endswith("_kib")}
    require(0 < memory["loaded_pss_kib"] <= memory["peak_pss_kib"] <= memory["peak_rss_kib"]
            and 0 < memory["closed_pss_kib"] <= memory["peak_pss_kib"], "invalid desktop memory samples")
    if sampler.get("peak_details"):
        require(1 <= field(data, "processes_at_peak_rss") <= 64
                and 1 <= field(data, "processes_at_peak_pss") <= 64
                and 0 < field(data, "pss_at_peak_rss_kib") <= memory["peak_pss_kib"]
                <= field(data, "rss_at_peak_pss_kib") <= memory["peak_rss_kib"],
                "inconsistent memory peaks")
    require(2 <= field(data, "idle_processes") <= 64
            and 2 <= field(data, "active_samples") <= field(data, "samples") - 3
            and 0 < field(data, "collection_ns") < TIMEOUT * 10**9, "incomplete resource samples")
    duration = field(data, "idle_ns")
    require(4_999_000_000 <= duration < TIMEOUT * 10**9, "invalid idle window")
    seconds = field(data, "idle_ticks") / sampler["ticks_per_second"]
    return dict(memory, idle_cpu_percent=100 * seconds * 10**9 / duration)


def validate(doc, *, comparison):
    require(isinstance(doc, dict) and doc.get("document_type") == "linux_desktop_baseline"
            and field(doc, "schema_version") == 1, "expected a version 1 Linux desktop baseline")
    require(isinstance(doc.get("git_commit"), str)
            and re.fullmatch("[0-9a-f]{40}", doc["git_commit"]), "invalid git_commit")
    for key in ("worktree_dirty", "executable_sha256", "harness_sha256", "build_flags_sha256",
                "kernel", "cpu_model", "gcc", "rustc", "engine_fingerprint"):
        field(doc, key)
    require(field(doc, "platform") == "x86_64" and field(doc, "logical_cpus_available") > 0,
            "invalid machine context")
    display = doc.get("display")
    require(isinstance(display, dict)
            and all(isinstance(display.get(k), str) and display[k].strip() for k in ("renderer", "version"))
            and all(type(display.get(k)) in (int, float) and 0 < display[k] <= 65536
                    for k in ("width", "height", "scale")), "invalid desktop display")
    repeats = field(doc, "repeats")
    if "sampler" in doc:
        sampler = doc["sampler"]
        require(field(sampler, "ticks_per_second") > 0 and field(sampler, "period_ms") == resources.PERIOD_MS,
                "invalid resource sampler")
        # The initial reports recorded independent maxima only.
        require("peak_details" not in sampler or sampler["peak_details"] is True, "invalid peak sampling mode")
    require((3 if comparison else 1) <= repeats <= 20,
            "need 3–20 rounds for comparisons or 1–20 to record")
    inputs = doc.get("inputs")
    require(isinstance(inputs, dict) and set(inputs) == set(CASES), "incomplete input set")
    for identity in inputs.values():
        field(identity, "input_sha256")
        require(all(field(identity, k) > 0 for k in ("input_bytes", "branch", "marker")), "invalid fixture")
    rows = doc.get("runs")
    require(isinstance(rows, list) and len(rows) == len(CASES) * repeats, "incomplete run set")
    for i, row in enumerate(rows):
        name = CASES[i % len(CASES)]
        repeat = i // len(CASES) + 1
        require(isinstance(row, dict) and row.get("fixture") == name and field(row, "repeat") == repeat,
                f"expected {name} round {repeat}")
        try:
            require(("resources" in row) == ("sampler" in doc), "resource mode mismatch")
            if "resources" in row:
                resource_metrics(row["resources"], sampler)
            for k in LIMITS:
                value = field(row, k)
                require(value > 0 and (not k.endswith("_ms") or value < TIMEOUT * 1000),
                        f"invalid measurement for {k}")
            require(row["startup_ms"] <= row["listing_ms"] <= row["first_code_ms"] < TIMEOUT * 1000,
                    "invalid startup sequence")
            require(field(row, "cached_adoption_ms") <= row["cached_ms"], "inconsistent cache timing")
            reopen = sum(field(row, key) for key in ("reopen_before_open_ms", "reopen_open_ms",
                                                     "reopen_after_open_ms"))
            require(abs(reopen - row["reopen_ms"]) < 1e-6 and row["initial_open_ms"] <= row["listing_ms"],
                    "inconsistent Open timing")
            overlap = field(row, "analysis_frames")
            require(0 < overlap <= FRAMES, "missing analysis during frame workload")
            frame_metrics(row.get("frames_us"))
            intervals = [pair[0] for pair in row["frames_us"]]
            elapsed = round(row["analysis_ms"] * 1000)
            require(sum(intervals[:overlap - 1]) <= elapsed
                    and (overlap == FRAMES or elapsed <= sum(intervals[:overlap])),
                    "inconsistent analysis overlap")
            proof = row.get("evidence")
            field(proof, "main_sha256")
            field(proof, "analysis_sha256")
            field(proof, "analysis_partial")
            require(field(proof, "function") == inputs[name]["branch"]
                    and field(proof, "selected") > proof["function"]
                    and field(proof, "functions") > (1024 if name == "expanded" else 0)
                    and field(proof, "name_bytes") > 0
                    and field(proof, "memory_bytes") > (2097152 if name == "expanded" else 0),
                    "incomplete analysis or search coverage")
            marker = inputs[name]["marker"]
            require(proof.get("memory_hits") == [[marker + 1, 6], [marker + 8, 6]],
                    "wrong wildcard memory matches")
        except ValueError as error:
            raise ValueError(f"{name} round {repeat}: {error}") from None


def record(repeats, sample_resources):
    require(sys.platform == "linux" and platform.machine() == "x86_64" and os.environ.get("DISPLAY"),
            "native desktop benchmark requires Linux x86-64 with an X11 display")
    require(1 <= repeats <= 20, "use 1–20 repetitions")
    executable, profile = build()
    output = ROOT / "target/desktop-baseline"
    output.mkdir(parents=True, exist_ok=True)
    settings = {k: v for k, v in os.environ.items() if k.startswith(
        ("CARGO_PROFILE_RELEASE_", "MESA_", "LIBGL_", "GALLIUM_", "WINIT_")) or k in (
            "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "LP_NUM_THREADS", "vblank_mode")}
    cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    protocol = [Path(__file__), ROOT / "src/app/desktop_benchmark.rs"]
    if sample_resources:
        protocol.append(Path(resources.__file__))
    report = {
        "document_type": "linux_desktop_baseline", "schema_version": 1,
        "git_commit": command("git", "rev-parse", "HEAD"),
        "worktree_dirty": bool(command("git", "status", "--porcelain")),
        "platform": platform.machine(), "kernel": platform.release(), "cpu_model": cpu,
        "rustc": command("rustc", "+1.98.1", "-vV"), "gcc": command("gcc", "--version"),
        "build_flags_sha256": hashlib.sha256(json.dumps([settings, profile], sort_keys=True).encode()).hexdigest(),
        "executable_sha256": digest(executable),
        "harness_sha256": hashlib.sha256("".join(map(digest, protocol)).encode()).hexdigest(),
        "repeats": repeats, "runs": [],
    }
    if sample_resources:
        report["sampler"] = {"period_ms": resources.PERIOD_MS, "ticks_per_second": os.sysconf("SC_CLK_TCK"),
                             "peak_details": True}
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        folder = Path(tmp)
        fixtures = {name: fixture(folder, name) for name in CASES}
        report["inputs"] = {name: identity for name, (_, identity) in fixtures.items()}
        # One uncounted launch populates the private graphics cache.
        for repeat in range(repeats + 1):
            for name, (binary, identity) in fixtures.items():
                if not repeat and name != CASES[0]:
                    continue
                print(f"{name} {repeat}/{repeats}" if repeat else "Warming up desktop", file=sys.stderr)
                row = run_desktop(executable, binary, identity, folder, sample_resources=sample_resources)
                for key in ("display", "engine_fingerprint", "logical_cpus_available"):
                    value = row.pop(key)
                    require(report.setdefault(key, value) == value, f"{key} changed during measurement")
                if repeat:
                    report["runs"].append(dict(row, fixture=name, repeat=repeat))
    require(digest(executable) == report["executable_sha256"], "desktop executable changed during run")
    validate(report, comparison=False)
    with tempfile.NamedTemporaryFile(mode="w", dir=output, prefix="desktop-", suffix=".json",
                                     encoding="utf-8", delete=False) as file:
        json.dump(report, file, allow_nan=False)
        file.write("\n")
    print(f"Desktop baseline: {file.name}", file=sys.stderr)
    return report


def load(path):
    with path.open("rb") as source:
        data = source.read(gate.MAX_BYTES + 1)
    require(len(data) <= gate.MAX_BYTES, "desktop report exceeds 4 MiB")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=gate.unique_object,
                     parse_float=gate.finite_float, parse_constant=gate.finite_float)
    validate(doc, comparison=True)
    return doc


def summary(doc, baseline=None):
    def build_id(d):
        return {k: d[k] for k in ("git_commit", "worktree_dirty", "executable_sha256")}

    if baseline is not None:
        validate(doc, comparison=True)
        require(doc.get("sampler") == baseline.get("sampler"), "incompatible sampler or measurement mode")
        for key in ("platform", "kernel", "cpu_model", "logical_cpus_available", "rustc", "gcc",
                    "build_flags_sha256", "harness_sha256", "engine_fingerprint", "display", "repeats", "inputs"):
            require(doc[key] == baseline[key], f"incompatible {key}")
    result = {"schema_version": 1, "status": "recorded" if baseline is None else "passed",
              "baseline": build_id(baseline) if baseline else None, "candidate": build_id(doc),
              "display": doc["display"], "repeats": doc["repeats"], "fixtures": {},
              "mode": "resources" if "sampler" in doc else "latency"}
    for name in CASES:
        def rows(source):
            if "sampler" in source:
                return [dict(r, **resource_metrics(r["resources"], source["sampler"]))
                        for r in source["runs"] if r["fixture"] == name]
            # Both timestamps share a launch anchor and differ by whole microseconds.
            return [dict(r, listing_to_code_ms=round(r["first_code_ms"] - r["listing_ms"], 3),
                         **frame_metrics(r["frames_us"])) for r in source["runs"] if r["fixture"] == name]

        current = rows(doc)
        reference = rows(baseline) if baseline is not None else current
        evidence = reference[0]["evidence"]
        require(all(row["evidence"] == evidence for row in reference), f"{name}: unstable reference evidence")
        changed = [r["repeat"] for r in current if r["evidence"] != evidence]
        metrics = {}
        checks = resources.LIMITS if "sampler" in doc else {**LIMITS, **DERIVED_LIMITS}
        for key, limits in checks.items():
            values = [r[key] for r in current]
            if baseline is None:
                metric = {"candidate": statistics.median(values)}
            else:
                metric = gate.compare_metric([r[key] for r in reference], values, *limits)
            if key in TARGETS:
                target = TARGETS[key]
                metric.update(target=target, meets_target=metric["candidate"] < target,
                              target_hits=sum(value < target for value in values))
                if baseline is not None:
                    metric["baseline_target_hits"] = sum(r[key] < target for r in reference)
            metrics[key] = metric
        if baseline is not None and "sampler" not in doc:
            # Showing the listing earlier can lengthen this gap even when
            # pseudocode arrives sooner. Also require a consistent delay
            # from launch, without applying the full startup allowance twice.
            gap = metrics["listing_to_code_ms"]
            code = metrics["first_code_ms"]
            if gap["regression"] and code["higher_pair_fraction"] < 0.9:
                gap.update(regression=False, gap_only=True)
        if changed or any(m.get("regression") for m in metrics.values()):
            result["status"] = "failed"
        case = result["fixtures"][name] = {
            "metrics": metrics, "output_changes": changed, "analysis_partial": evidence["analysis_partial"],
            "input_sha256": doc["inputs"][name]["input_sha256"],
        }
        if "sampler" in doc:
            case["median_sample_ms"] = statistics.median(
                r["resources"]["collection_ns"] / r["resources"]["samples"] / 1e6 for r in current)
            if doc["sampler"].get("peak_details"):
                if baseline is not None:
                    case["baseline_rss_groups"] = resources.rss_groups(reference)
                case["candidate_rss_groups"] = resources.rss_groups(current)
            continue
        # The amount of analysis overlapping the fixed 60 frames varies. Report
        # its pooled p95 separately, without using it as a fixed-work gate.
        overlap = [pair[0] for r in current for pair in r["frames_us"][:r["analysis_frames"]]]
        case.update(cached_adoption_ms=statistics.median(r["cached_adoption_ms"] for r in current),
                    slowest_interval=slowest_interval(current),
                    analysis_over_budget=sum(interval * 60 > 1_000_000 for interval in overlap),
                    analysis_frames=len(overlap), analysis_interval_p95_ms=p95_ms(overlap),
                    frames=len(current) * FRAMES,
                    over_budget=sum(pair[0] * 60 > 1_000_000 for r in current for pair in r["frames_us"]))
    return result


def table(result):
    def revision(build):
        return build["git_commit"][:12] + (" (dirty)" if build["worktree_dirty"] else "")

    prefix = revision(result["baseline"]) + " -> " if result["baseline"] else ""
    rounds = "round" if result["repeats"] == 1 else "rounds"
    print(f"{prefix}{revision(result['candidate'])}  |  {result['repeats']} {rounds}  |  {result['mode']} medians")
    for name, case in result["fixtures"].items():
        if "median_sample_ms" in case:
            print(f"{name}  |  {case['median_sample_ms']:.2f} ms per process-tree sample")
            for source in ("baseline", "candidate"):
                for group in case.get(source + "_rss_groups", []):
                    print(f"  {source}  |  runs {group['runs']}  |  processes at peak RSS {group['processes']}"
                          f"  |  median RSS / PSS at that snapshot"
                          f"  {group['rss_kib'] / 1024:.2f} / {group['pss_kib'] / 1024:.2f} MiB")
        else:
            print(f"{name}  |  {case['analysis_over_budget']}/{case['analysis_frames']} over budget during analysis"
                  f" (p95 {case['analysis_interval_p95_ms']:.2f} ms)  |  "
                  f"{case['over_budget']}/{case['frames']} over 16.67 ms overall")
            slow = case["slowest_interval"]
            phase = "during" if slow["during_analysis"] else "after"
            print(f"  Longest interval {slow['interval_ms']:.2f} ms including {slow['ui_ms']:.2f} ms UI"
                  f" (round {slow['repeat']}, interval {slow['interval']}, started {phase} analysis)")
            print(f"  Cached lookup and adoption took {1000 * case['cached_adoption_ms']:.1f} µs")
        if case["analysis_partial"]:
            print("  Partial discovery in reference")
        if case["output_changes"]:
            print(f"  FAIL results changed in rounds {case['output_changes']}")
        for key, metric in case["metrics"].items():
            before = f"{metric['baseline']:10.2f} -> " if "baseline" in metric else ""
            warning = "FAIL" if metric.get("regression") else "noise" if metric.get("noisy_increase") else ""
            if metric.get("gap_only"):
                warning = "longer gap only"
            target = ""
            if "target_hits" in metric:
                count = result["repeats"]
                hits = f"{metric['baseline_target_hits']}/{count} -> " if "baseline_target_hits" in metric else ""
                target = f"under target {hits}{metric['target_hits']}/{count}"
                if not metric["meets_target"]:
                    target += " (median at or above target)"
            print(f"  {key:<24} {before}{metric['candidate']:10.2f}  {warning} {target}".rstrip())
    print(result["status"].upper())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, help="rounds per fixture, default 3 (9+ recommended)")
    parser.add_argument("--resources", action="store_true", help="sample memory and idle CPU instead of gating time")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--baseline", type=Path, help="check the new measurement against this report")
    group.add_argument("--compare", nargs=2, type=Path, metavar=("BASE", "NEW"), help="offline comparison only")
    args = parser.parse_args()
    try:
        if args.compare:
            require(args.repeats is None and not args.resources, "--repeats and --resources apply only when recording")
            before, after = map(load, args.compare)
        else:
            before = load(args.baseline) if args.baseline else None
            repeats = args.repeats if args.repeats is not None else before["repeats"] if before else 3
            require(not before or repeats == before["repeats"], "incompatible repeats")
            require(not before or not args.resources or "sampler" in before, "expected a resource baseline")
            after = record(repeats, args.resources or bool(before and "sampler" in before))
        result = summary(after, before)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError, OverflowError, KeyError) as error:
        print(f"Cannot benchmark desktop: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        table(result)
    return int(result["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
