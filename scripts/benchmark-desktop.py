#!/usr/bin/env python3
"""Record native Linux or Windows desktop baselines or compare two saved reports."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
CASES = ("sample", "expanded")
LARGE_CASES = (*CASES, "large")
SCALE_CASES = (*CASES, "medium", "dense", "large")
WINDOWS = sys.platform == "win32"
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
fixtures = sibling("native-fixtures")
require, field = gate.require, gate.field


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def command(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def build(source=ROOT):
    # Keep the instrumented executable away from normal release artifacts.
    output = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target/desktop-baseline/build")).resolve()
    lines = command("cargo", "+1.98.1", "build", "--release", "--locked", "--bin", "ghidra-rust",
                    "--features", "capture,performance", "--target-dir", output,
                    "--message-format=json-render-diagnostics", cwd=source)
    package = [r for r in map(json.loads, lines.splitlines())
               if r.get("target", {}).get("name") in ("ghidra-rust", "ghidra_rust")]
    if source != ROOT:
        rebuilt = {r["target"]["name"] for r in package if r.get("fresh") is False}
        require(rebuilt == {"ghidra-rust", "ghidra_rust"},
                "Cargo reused application artifacts from another revision, use a clean CARGO_TARGET_DIR")
    artifacts = [r for r in package if r.get("executable") and r["target"]["name"] == "ghidra-rust"]
    require(len(artifacts) == 1 and sorted(artifacts[0]["features"]) == ["capture", "performance"]
            and not artifacts[0]["profile"]["debug_assertions"], "expected release capture,performance build")
    return Path(artifacts[0]["executable"]), artifacts[0]["profile"]


def fixture(directory, name):
    binary, symbols = fixtures.build(directory, name)
    return binary, {"input_sha256": digest(binary), "input_bytes": binary.stat().st_size,
                    "branch": symbols["branch_loop"], "main": symbols["main"],
                    "marker": symbols["search_wildcard_marker"]}


def worker_start(records):
    launches = [r for r in records if r["phase"] == "worker_start"]
    spawns = [r for r in records if r["phase"] == "worker_spawn"]
    require(len(launches) == len(spawns) == 1, "expected one worker launch")
    launch, spawn = launches[0], spawns[0]
    require(launch["value"] == spawn["value"] > 0
            and launch["start_us"] <= spawn["start_us"]
            and spawn["start_us"] + spawn["elapsed_us"] <= launch["start_us"] + launch["elapsed_us"],
            "invalid worker spawn or process ID")
    return launch, spawn


def open_costs(records, start, end, *, reopening):
    # A new worker reuses request IDs. Restrict the join to the corresponding
    # launch or reopen interval and require a unique terminal adoption.
    window = [r for r in records if start <= r["start_us"] <= end]
    launch, spawn = worker_start(window)
    requests = [r for r in window if r["phase"] == "open"]
    require(len(requests) == 1, "expected one Open")
    request = requests[0]
    replies = [r for r in window if r["phase"] == "gui_reply_adoption"
               and r["request"] == request["request"]]
    require(len(replies) == 1, "missing or ambiguous Open adoption")
    adopted = replies[0]["start_us"] + replies[0]["elapsed_us"]
    require(launch["start_us"] + launch["elapsed_us"] <= request["start_us"] <= replies[0]["start_us"]
            and adopted <= end, "invalid Open timing")
    elapsed = (adopted - request["start_us"]) / 1000
    prefix = "reopen" if reopening else "initial"
    result = {prefix + "_worker_ms": launch["elapsed_us"] / 1000,
              prefix + "_spawn_ms": spawn["elapsed_us"] / 1000,
              prefix + "_worker_pid": launch["value"], prefix + "_open_ms": elapsed}
    validations = [r for r in window if r["phase"] == "reply_reader_validation"
                   and r["request"] == request["request"]]
    require(len(validations) == 1 and validations[0]["peer"] == launch["value"],
            "missing or ambiguous Open reader")
    ready = validations[0]["start_us"] + validations[0]["elapsed_us"]
    require(request["start_us"] <= validations[0]["start_us"] <= ready <= replies[0]["start_us"],
            "invalid Open reader timing")
    result[prefix + "_to_reader_ms"] = (ready - request["start_us"]) / 1000
    result[prefix + "_adoption_wait_ms"] = (replies[0]["start_us"] - ready) / 1000
    result[prefix + "_adoption_ms"] = replies[0]["elapsed_us"] / 1000
    early = [r for r in window if r["phase"] == "launch_open_adoption"]
    if early:
        require(not reopening and len(early) == 1
                and ready <= early[0]["start_us"] <= replies[0]["start_us"]
                and adopted <= early[0]["start_us"] + early[0]["elapsed_us"],
                "invalid pre-window Open adoption")
    if not reopening:
        result["initial_pre_window"] = bool(early)
        return result
    require(not any(r["phase"] in ("graph", "prepare_decompile", "decompile") for r in window),
            "saved view was recomputed on reopen")
    return {**result, "reopen_before_open_ms": (request["start_us"] - start) / 1000,
            "reopen_after_open_ms": (end - adopted) / 1000}


def check_trace(records, pid):
    require(records and records[0]["phase"] == "trace_started"
            and records[-1]["phase"] == "trace_health" and records[-1]["value"] == len(records) - 1
            and all(r["pid"] == pid and not r["dropped"] and r.get("panicking") is False
                    and r["phase"] != "trace_limit_reached" for r in records),
            "incomplete, mixed, panicking or dropped client trace")


def measure_trace(records, pid, started_ns, ended_ns):
    check_trace(records, pid)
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
        "cached_main": markers["cached_begin"]["value"],
        "cached_adoption_ms": adoption[0]["elapsed_us"] / 1000,
        "cached_through_adoption_ms": (
            adoption[0]["start_us"] + adoption[0]["elapsed_us"] - times["cached_begin"]) / 1000,
        "analysis_ms": (analysis[2]["start_us"] - active[0][1]) / 1000,
        "project_bytes": markers["project_bytes"]["value"],
        "frames_us": samples, "analysis_frames": min(len(analyzing), FRAMES),
    }
    for phase in ("cached", "text", "memory", "save", "reopen"):
        result[phase + "_ms"] = (times[phase + "_end"] - times[phase + "_begin"]) / 1000
    result.update(open_costs(records, 0, times["listing"], reopening=False))
    result.update(open_costs(records, times["reopen_begin"], times["reopen_end"], reopening=True))
    return result


def worker_open(records, pid, size):
    """Join only a successful published Open. Later worker termination is normal."""
    published = [i for i, r in enumerate(records)
                 if r["phase"] == "request_published" and r["request"] == r["value"] == 1]
    require(len(published) == 1 and records[0]["phase"] == "trace_started",
            "worker did not publish Open")
    prefix = records[:published[0] + 1]
    require(all(r["pid"] == pid and not r["dropped"] and r.get("panicking") is False
                and r["phase"] != "trace_limit_reached" for r in prefix), "unhealthy worker Open")

    def one(phase):
        found = [r for r in prefix if r["phase"] == phase and r["request"] == 1]
        require(len(found) == 1, f"missing or ambiguous worker {phase}")
        return found[0]

    require(one("request_result_error")["value"] == 0, "worker Open failed")
    scan = one("open_snapshot_copy")
    staged, retained, expand_us = size, size, 0
    if any(r["phase"] in ("open_snapshot_staged_bytes", "open_snapshot_retained_bytes", "snapshot_expand")
           for r in prefix):
        staged = one("open_snapshot_staged_bytes")["value"]
        retained = one("open_snapshot_retained_bytes")["value"]
        require(0 <= staged == retained <= size, "inconsistent staged snapshot")
        if any(r["phase"] == "snapshot_expand" for r in prefix):
            expanded = one("snapshot_expand")
            require(staged < size and expanded["value"] == size, "inconsistent expanded snapshot")
            expand_us = expanded["elapsed_us"]
    loader, builder = (one(key)["value"] for key in ("open_loader_bytes", "open_builder_bytes"))
    registry = (one("open_language_registry")
                if any(r["phase"] == "open_language_registry" for r in prefix) else None)
    require(size == scan["value"] == loader == one("open_read")["value"] and builder in (0, size),
            "inconsistent image byte counts")
    return {"open_ms": one("open")["elapsed_us"] / 1000,
            "engine_ms": one("open_engine_image")["elapsed_us"] / 1000,
            "registry_ms": registry["elapsed_us"] / 1000 if registry else 0,
            "registry_bytes": registry["value"] if registry else 0,
            "copy_ms": (scan["elapsed_us"] + expand_us) / 1000,
            "scan_bytes": size, "staged_bytes": staged, "retained_snapshot_bytes": retained,
            "loader_bytes": loader, "builder_bytes": builder, "duplicate_bytes": retained + builder}


def process_trace(root, pid):
    paths = list(root.glob(f"trace-{pid}-*.jsonl"))
    require(len(paths) == 1, f"expected a unique trace for PID {pid}")
    return trace.read_trace(paths[0])


def run_desktop(executable, binary, identity, directory, *, sample_resources=False, profiler=None):
    require(not (sample_resources and profiler), "profile and sample memory in separate runs")
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        root = Path(temporary)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GHIDRA_RUST_")}
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("WAYLAND_SOCKET", None)
        env.update(GHIDRA_RUST_BENCH_DESKTOP=identity["input_sha256"], GHIDRA_RUST_PERF_DIR=temporary,
                   XDG_DATA_HOME=temporary, XDG_CONFIG_HOME=temporary, TMPDIR=temporary,
                   TEMP=temporary, TMP=temporary, XDG_CACHE_HOME=str(directory / "cache"))
        env.pop("EFRAME_SCREENSHOT_TO", None)
        if sample_resources:
            env["GHIDRA_RUST_BENCH_RESOURCES"] = "1"
        # communicate(timeout) on Windows doesn't expose partial output.
        # The desktop flushes one small, complete JSON line after verification.
        output, errors = root / "result.json", root / "stderr.log"
        with output.open("xb") as out, errors.open("xb") as err:
            cpu = resources.cpu_times()
            start = time.perf_counter_ns()
            with subprocess.Popen([executable, binary], env=env, cwd=root, start_new_session=not WINDOWS,
                                  stdout=out, stderr=err, stdin=subprocess.DEVNULL) as child:
                try:
                    if sample_resources:
                        samples = resources.observe(child, TIMEOUT, lambda: output.stat().st_size > 0)
                    else:
                        child.wait(timeout=TIMEOUT)
                except BaseException:
                    if child.poll() is None:
                        if WINDOWS:
                            child.kill()  # closing the desktop's job handle kills its worker
                        else:
                            os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                    raise
            end = time.perf_counter_ns()
            load = resources.busy_percent(cpu, resources.cpu_times())
        if child.returncode:
            with errors.open("rb") as log:
                log.seek(max(0, errors.stat().st_size - 2000))
                raise ValueError(f"desktop exited {child.returncode}: {log.read().decode(errors='replace')}")
        require(0 < output.stat().st_size <= 65536, "missing or oversized desktop result")
        result = json.loads(output.read_bytes())
        records, partial = process_trace(root, child.pid)
        require(not partial, "truncated desktop trace")
        result.update(measure_trace(records, child.pid, start, end))
        result["host_busy_percent"] = load
        if profiler:
            result.update(profiler(records, result))
        if WINDOWS:
            for phase in ("initial", "reopen"):
                pid = result[phase + "_worker_pid"]
                worker, _ = process_trace(root, pid)
                result[phase + "_worker_open"] = worker_open(worker, pid, identity["input_bytes"])
        if sample_resources:
            result["resources"] = resources.summarize(samples, records, child.pid, windows=WINDOWS)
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
    windows = sampler.get("tree") == "toolhelp"
    first, second = resources.memory_names(windows)
    limits = resources.WINDOWS_LIMITS if windows else resources.LIMITS
    memory = {key: field(data, key) for key in limits if key.endswith("_kib")}
    resident, other = memory[f"peak_{first}_kib"], memory[f"peak_{second}_kib"]
    require(0 < memory[f"loaded_{second}_kib"] <= other and 0 < memory[f"closed_{second}_kib"] <= other
            and resident > 0 and (windows or other <= resident), "invalid desktop memory samples")
    if sampler.get("peak_details"):
        at_other = field(data, f"{first}_at_peak_{second}_kib")
        require(1 <= field(data, f"processes_at_peak_{first}") <= 64
                and 1 <= field(data, f"processes_at_peak_{second}") <= 64
                and 0 < field(data, f"{second}_at_peak_{first}_kib") <= other
                and 0 < at_other <= resident and (windows or other <= at_other),
                "inconsistent memory peaks")
    if sampler.get("process_split"):
        require(windows and sampler["process_split"] is True, "invalid process split")
        for phase in ("loaded", "peak_private", "peak_working_set"):
            for metric in ("private", "working_set"):
                key = f"{metric}_at_{phase}_kib"
                root, children = (field(data, who + "_" + key) for who in ("desktop", "children"))
                total = root + children
                if phase == "loaded":
                    expected = data["loaded_private_kib"] if metric == "private" else total
                else:
                    expected = data[phase + "_kib"] if phase == "peak_" + metric else data[key]
                require(0 < root <= total == expected <= data[f"peak_{metric}_kib"]
                        and (phase != "loaded" or children > 0), "invalid process split")
    require(2 <= field(data, "idle_processes") <= 64
            and 2 <= field(data, "active_samples") <= field(data, "samples") - 3
            and 0 < field(data, "collection_ns") < TIMEOUT * 10**9, "incomplete resource samples")
    duration = field(data, "idle_ns")
    require(4_999_000_000 <= duration < TIMEOUT * 10**9, "invalid idle window")
    seconds = field(data, "idle_ticks") / sampler["ticks_per_second"]
    result = dict(memory, idle_cpu_percent=100 * seconds * 10**9 / duration)
    window = data.get("frame_cpu")
    if window is not None:
        elapsed = field(window, "duration_ns")
        require(100_000_000 <= elapsed < TIMEOUT * 10**9
                and 2 <= field(window, "processes") <= 64
                and 3 <= field(window, "samples") <= data["active_samples"],
                "incomplete active CPU window")
        used = field(window, "ticks") / sampler["ticks_per_second"]
        result["frame_cpu_percent"] = 100 * used * 10**9 / elapsed
    return result


def validate_worker(data, size):
    retained = field(data, "retained_snapshot_bytes") if "retained_snapshot_bytes" in data else size
    registry_ms = field(data, "registry_ms") if "registry_ms" in data else 0
    require(field(data, "scan_bytes") == field(data, "loader_bytes") == size
            and ("staged_bytes" not in data and retained == size
                 or "staged_bytes" in data and 0 <= field(data, "staged_bytes") == retained <= size)
            and field(data, "builder_bytes") in (0, size)
            and field(data, "duplicate_bytes") == retained + data["builder_bytes"]
            and ("registry_bytes" not in data or field(data, "registry_bytes") >= 0)
            and field(data, "engine_ms") + field(data, "copy_ms") + registry_ms <= field(data, "open_ms"),
            "invalid worker Open evidence")


def validate_evidence(proof, name, identity):
    field(proof, "main_sha256")
    field(proof, "analysis_sha256")
    field(proof, "analysis_partial")
    require(field(proof, "function") == identity["branch"]
            and field(proof, "selected") > proof["function"]
            and field(proof, "functions") > (fixtures.EXTRA_FUNCTIONS if name != "sample" else 0)
            and field(proof, "name_bytes") > 0
            and field(proof, "memory_bytes") > fixtures.PAYLOAD[name],
            "incomplete analysis or search coverage")
    marker = identity["marker"]
    require(proof.get("memory_hits") == [[marker + 1, 6], [marker + 8, 6]],
            "wrong wildcard memory matches")


def validate(doc, *, comparison):
    require(isinstance(doc, dict), "expected a desktop baseline")
    legacy = field(doc, "schema_version") == 1
    windows = doc.get("document_type") == "windows_desktop_baseline"
    require((not windows or not legacy) and (windows or doc.get("document_type") == "linux_desktop_baseline")
            and doc["schema_version"] in (1, 2), "invalid desktop baseline type or version")
    require(isinstance(doc.get("git_commit"), str)
            and re.fullmatch("[0-9a-f]{40}", doc["git_commit"]), "invalid git_commit")
    for key in ("worktree_dirty", "executable_sha256", "harness_sha256", "build_flags_sha256",
                "kernel", "cpu_model", "rustc", "engine_fingerprint"):
        field(doc, key)
    if legacy:
        field(doc, "gcc")
    else:
        require(isinstance(doc.get("compiler"), str) and doc["compiler"].strip(), "missing compiler")
        field(doc, "graphics_sha256")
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
        if not legacy:
            require(sampler.get("tree") == ("toolhelp" if windows else "proc")
                    and sampler.get("peak_details") and (not windows or sampler["ticks_per_second"] == 10**7),
                    "incompatible native sampler")
    require((3 if comparison else 1) <= repeats <= 20,
            "need 3–20 rounds for comparisons or 1–20 to record")
    inputs = doc.get("inputs")
    cases = CASES
    if not legacy and isinstance(inputs, dict) and "large" in inputs:
        cases = SCALE_CASES if "medium" in inputs else LARGE_CASES
    require(isinstance(inputs, dict) and set(inputs) == set(cases), "incomplete input set")
    for identity in inputs.values():
        field(identity, "input_sha256")
        require(all(field(identity, k) > 0 for k in ("input_bytes", "branch", "marker")), "invalid fixture")
        if not legacy:
            require(field(identity, "main") > 0 and identity["main"] != identity["branch"], "invalid main")
    rows = doc.get("runs")
    require(isinstance(rows, list) and len(rows) == len(cases) * repeats, "incomplete run set")
    retained = {}
    for i, row in enumerate(rows):
        name = cases[i % len(cases)]
        repeat = i // len(cases) + 1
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
            if not legacy:
                require(type(row.get("host_busy_percent")) in (int, float)
                        and 0 <= row["host_busy_percent"] <= 100, "invalid host load")
                require(field(row, "cached_main") == inputs[name]["main"], "wrong cached destination")
                require(type(row.get("initial_pre_window", False)) is bool, "invalid startup path")
                require(row["cached_adoption_ms"] <= field(row, "cached_through_adoption_ms") <= row["cached_ms"],
                        "invalid cache setup interval")
                require(0 < field(row, "initial_worker_ms") <= row["listing_ms"] - row["initial_open_ms"]
                        and 0 < field(row, "reopen_worker_ms") <= row["reopen_before_open_ms"],
                        "invalid worker setup interval")
                for phase in ("initial", "reopen"):
                    if phase + "_to_reader_ms" in row:
                        duration = sum(field(row, phase + key) for key in
                                       ("_to_reader_ms", "_adoption_wait_ms", "_adoption_ms"))
                        require(abs(duration - row[phase + "_open_ms"]) < 1e-6, "inconsistent Open phases")
                    require(field(row, phase + "_worker_pid") > 0, "missing worker identity")
                    require(0 < field(row, phase + "_spawn_ms") <= row[phase + "_worker_ms"],
                            "invalid process creation duration")
                    if windows:
                        worker = row.get(phase + "_worker_open")
                        validate_worker(worker, inputs[name]["input_bytes"])
                        require(retained.setdefault(name, worker["duplicate_bytes"]) == worker["duplicate_bytes"],
                                "unstable worker image ownership")
            overlap = field(row, "analysis_frames")
            require(0 < overlap <= FRAMES, "missing analysis during frame workload")
            frame_metrics(row.get("frames_us"))
            intervals = [pair[0] for pair in row["frames_us"]]
            elapsed = round(row["analysis_ms"] * 1000)
            require(sum(intervals[:overlap - 1]) <= elapsed
                    and (overlap == FRAMES or elapsed <= sum(intervals[:overlap])),
                    "inconsistent analysis overlap")
            validate_evidence(row.get("evidence"), name, inputs[name])
        except ValueError as error:
            raise ValueError(f"{name} round {repeat}: {error}") from None


def protocol_hash():
    protocol = [Path(__file__), ROOT / "src/app/desktop_benchmark.rs",
                Path(fixtures.__file__), Path(resources.__file__), Path(trace.__file__)]
    if WINDOWS:
        protocol.append(Path(resources.win.__file__))
    return hashlib.sha256("".join(map(digest, protocol)).encode()).hexdigest()


def build_info(source=ROOT, revision=None):
    executable, profile = build(source)
    settings = {k: v for k, v in os.environ.items() if k.startswith(
        ("CARGO_PROFILE_RELEASE_", "MESA_", "LIBGL_", "GALLIUM_", "WINIT_")) or k in (
            "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
            "LP_NUM_THREADS", "vblank_mode")}
    return executable, {
        "git_commit": revision or command("git", "rev-parse", "HEAD"),
        "worktree_dirty": revision is None and bool(command("git", "status", "--porcelain")),
        "rustc": command("rustc", "+1.98.1", "-vV"),
        "build_flags_sha256": hashlib.sha256(json.dumps([settings, profile], sort_keys=True).encode()).hexdigest(),
        "executable_sha256": digest(executable), "harness_sha256": protocol_hash(),
    }


def build_probe(source, *, client=False):
    output = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target/desktop-baseline/build")).resolve()
    action = ("build", "--example", "worker-profile") if client else ("test", "--lib", "--no-run")
    target = "worker-profile" if client else "ghidra_rust"
    lines = command("cargo", "+1.98.1", *action, "--release", "--locked",
                    "--features", "capture,performance", "--target-dir", output,
                    "--message-format=json-render-diagnostics", cwd=source)
    probes = [r for r in map(json.loads, lines.splitlines()) if r.get("executable")
              and r["target"]["name"] == target and r["profile"]["test"] is (not client)]
    require(len(probes) == 1 and sorted(probes[0]["features"]) == ["capture", "performance"]
            and not probes[0]["profile"]["debug_assertions"]
            and (source == ROOT or not probes[0]["fresh"]), f"expected a fresh release {target} probe")
    return Path(probes[0]["executable"])


PROBES = Path("src/app/tests/performance.rs")


def archive_probes(source, overlay):
    """Optionally update only the ignored workload in a disposable archive."""
    path = source / PROBES
    require(source.resolve() != ROOT.resolve() and path.resolve(strict=True) == source.resolve() / PROBES
            and path.is_file() and path.stat().st_nlink == 1, "expected a private archived test module")
    original = digest(path)
    current = digest(ROOT / PROBES)
    if original != current:
        require(overlay, "different hot path scenario (use --overlay-hot-paths for a compatible test module)")
        shutil.copyfile(ROOT / PROBES, path)
        require(digest(path) == current, "test module changed during staging")
    return original, current


def stage(directory, revision=None, *, hot_paths=False, overlay=False):
    """Freeze one instrumented executable for later alternating pairs."""
    require(not overlay or (revision and hot_paths), "--overlay-hot-paths requires --revision and --with-hot-paths")
    require(not directory.exists(), "expected a new staging directory")
    if revision:
        # Build trusted local commits without switching branches or disturbing edits.
        require(hasattr(tarfile, "data_filter") and hasattr(tarfile.TarInfo, "replace"),
                "staging a revision requires Python 3.12+ or backported tarfile extraction filters")
        commit = command("git", "rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "source.tar"
            source = Path(temp) / "source"
            subprocess.run(["git", "archive", "--format=tar", "--output", archive, commit], cwd=ROOT, check=True)

            def fresh_source(member, destination):
                # Archive timestamps predate shared target artifacts. Use
                # extraction times for all local crates and their build inputs.
                return tarfile.data_filter(member, destination).replace(mtime=None)

            with tarfile.open(archive) as files:
                files.extractall(source, filter=fresh_source)
            hook = "src/app/desktop_benchmark.rs"
            require(digest(source / hook) == digest(ROOT / hook), "different native measurement scenario")
            exe, build_meta = build_info(source, commit)
            if hot_paths:
                client = build_probe(source, client=True)
                original, scenario = archive_probes(source, overlay)
                tests = build_probe(source)
    else:
        exe, build_meta = build_info()
        if hot_paths:
            client = build_probe(ROOT, client=True)
            original = scenario = digest(ROOT / PROBES)
            tests = build_probe(ROOT)
    directory.mkdir(parents=True)
    copy = directory / exe.name
    shutil.copy2(exe, copy)
    require(digest(copy) == build_meta["executable_sha256"], "binary changed while staging")
    with (directory / "build.json").open("x", encoding="utf-8") as stream:
        json.dump(build_meta, stream, allow_nan=False)
    if hot_paths:
        require(digest(ROOT / PROBES) == scenario, "test module changed during staging")
        probe = directory / ("hot-paths.exe" if WINDOWS else "hot-paths")
        shutil.copy2(tests, probe)
        require(digest(probe) == digest(tests), "library test changed while staging")
        driver = directory / client.name
        shutil.copy2(client, driver)
        require(digest(driver) == digest(client), "worker client changed while staging")
        with (directory / "hot-paths.json").open("x", encoding="utf-8") as stream:
            json.dump(dict(test_sha256=digest(probe), desktop_sha256=digest(copy),
                           client_sha256=digest(driver), original_scenario_sha256=original,
                           scenario_sha256=scenario), stream)


def staged(directory):
    folder = directory.resolve(strict=True)
    exe = folder / ("ghidra-rust.exe" if WINDOWS else "ghidra-rust")
    path = folder / "build.json"
    require(path.stat().st_size < 65536, "oversized staged metadata")
    meta = json.loads(path.read_bytes(), object_pairs_hook=gate.unique_object)
    require(isinstance(meta, dict) and set(meta) == {"git_commit", "worktree_dirty", "rustc",
            "build_flags_sha256", "executable_sha256", "harness_sha256"}, "invalid staged build metadata")
    require(digest(exe) == meta["executable_sha256"], "staged executable changed")
    require(meta["harness_sha256"] == protocol_hash(), "staged measurement protocol differs")
    return exe, meta


def host():
    if WINDOWS:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    else:
        cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                   if line.startswith("model name"))
    return {"platform": "x86_64", "kernel": platform.version() if WINDOWS else platform.release(),
            "cpu_model": cpu, "compiler": fixtures.compiler()}


def require_native_platform():
    require(sys.maxsize > 2**32 and ((WINDOWS and platform.machine().lower() == "amd64")
            or (sys.platform == "linux" and platform.machine() == "x86_64")),
            "requires native Windows x64 or Linux x86-64")


def require_native_desktop():
    require_native_platform()
    require(WINDOWS or os.environ.get("DISPLAY"), "requires an X11 display on Linux")


def record(repeats, sample_resources, cases, pair):
    require_native_desktop()
    require((3 if pair else 1) <= repeats <= 20, "use 1–20 repetitions or 3–20 for paired runs")
    builds = list(map(staged, pair)) if pair else [build_info()]
    if pair:
        for k in ("rustc", "build_flags_sha256"):
            require(builds[0][1][k] == builds[1][1][k], f"incompatible {k}")
    output = ROOT / "target/desktop-baseline"
    output.mkdir(parents=True, exist_ok=True)
    graphics = {k: v for k, v in os.environ.items()
                if k.startswith(("MESA_", "LIBGL_", "GALLIUM_", "WINIT_")) or k in ("LP_NUM_THREADS", "vblank_mode")}
    common = dict(host(), schema_version=2, repeats=repeats,
                  graphics_sha256=hashlib.sha256(json.dumps(graphics, sort_keys=True).encode()).hexdigest(),
                  document_type="windows_desktop_baseline" if WINDOWS else "linux_desktop_baseline")
    if sample_resources:
        common["sampler"] = {"period_ms": resources.PERIOD_MS, "tree": "toolhelp" if WINDOWS else "proc",
                             "ticks_per_second": 10**7 if WINDOWS else os.sysconf("SC_CLK_TCK"),
                             "peak_details": True}
        if WINDOWS:
            common["sampler"]["process_split"] = True
    reports = [dict(common, **meta, runs=[]) for _, meta in builds]
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        folder = Path(tmp)
        inputs = {name: fixture(folder, name) for name in cases}
        for report in reports:
            report["inputs"] = {name: identity for name, (_, identity) in inputs.items()}
        # Warm each executable once, then reverse which build goes first
        # every round, with opposite orders on adjacent fixtures.
        for repeat in range(repeats + 1):
            for index, (name, (binary, identity)) in enumerate(inputs.items()):
                if not repeat and index:
                    continue
                order = range(len(builds))
                if (repeat + index) % 2 == 0:
                    order = reversed(order)
                for position, i in enumerate(order, 1):
                    report = reports[i]
                    label = report["git_commit"][:12]
                    print(f"{name} {repeat}/{repeats} {label}" if repeat else f"Warm-up {label}", file=sys.stderr)
                    row = run_desktop(builds[i][0], binary, identity, folder, sample_resources=sample_resources)
                    for key in ("display", "engine_fingerprint", "logical_cpus_available"):
                        value = row.pop(key)
                        require(report.setdefault(key, value) == value, f"{key} changed during measurement")
                    if repeat:
                        report["runs"].append(dict(row, fixture=name, repeat=repeat, order=position))
    for (exe, meta), report in zip(builds, reports):
        require(digest(exe) == meta["executable_sha256"], "desktop executable changed during run")
        validate(report, comparison=bool(pair))
        with tempfile.NamedTemporaryFile(mode="w", dir=output, prefix="desktop-", suffix=".json",
                                         encoding="utf-8", delete=False) as file:
            json.dump(report, file, allow_nan=False)
            file.write("\n")
        print(f"Desktop baseline: {file.name}", file=sys.stderr)
    return reports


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
        validate(baseline, comparison=True)
        validate(doc, comparison=True)
        require(doc.get("sampler") == baseline.get("sampler"), "incompatible sampler or measurement mode")
        for key in ("document_type", "schema_version", "platform", "kernel", "cpu_model",
                    "logical_cpus_available", "rustc", "gcc" if doc["schema_version"] == 1 else "compiler",
                    "build_flags_sha256", "harness_sha256", "engine_fingerprint", "display", "repeats", "inputs"):
            require(doc[key] == baseline[key], f"incompatible {key}")
        require(doc.get("graphics_sha256") == baseline.get("graphics_sha256"), "incompatible renderer settings")
    windows = doc["document_type"] == "windows_desktop_baseline"
    result = {"schema_version": 1, "status": "recorded" if baseline is None else "passed",
              "baseline": build_id(baseline) if baseline else None, "candidate": build_id(doc),
              "display": doc["display"], "repeats": doc["repeats"], "fixtures": {}, "windows": windows,
              "mode": "resources" if "sampler" in doc else "latency"}
    for name in doc["inputs"]:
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
        checks = {**LIMITS, **DERIVED_LIMITS}
        if doc["schema_version"] == 2:
            checks.update(initial_worker_ms=(0.2, 2), reopen_worker_ms=(0.2, 2))
        if "sampler" in doc:
            checks = resources.WINDOWS_LIMITS if windows else resources.LIMITS
        for key, limits in checks.items():
            values = [r[key] for r in current]
            if baseline is None:
                value, mad = gate.median_mad(values)
                metric = {"candidate": value, "candidate_mad": mad}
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
        if doc["schema_version"] == 2:
            for prefix, group in ([("", current), ("baseline_", reference)] if baseline else [("", current)]):
                loads = [r["host_busy_percent"] for r in group]
                case[prefix + "host_busy_percent"] = [min(loads), statistics.median(loads), max(loads)]
                timings = ["initial_spawn_ms", "reopen_spawn_ms", "cached_through_adoption_ms"]
                if all("initial_pre_window" in r for r in group):
                    case[prefix + "pre_window_opens"] = sum(r["initial_pre_window"] for r in group)
                for phase in ("initial", "reopen"):
                    if all(phase + "_to_reader_ms" in r for r in group):
                        timings.extend(phase + suffix for suffix in
                                       ("_to_reader_ms", "_adoption_wait_ms", "_adoption_ms"))
                for key in timings:
                    median, mad = gate.median_mad([r[key] for r in group])
                    case[prefix + key] = {"median": median, "mad": mad}
                rates = [r["evidence"]["memory_bytes"] * 1000 / (r["memory_ms"] * 2**20) for r in group]
                median, mad = gate.median_mad(rates)
                case[prefix + "memory_mib_per_s"] = {"median": median, "mad": mad}
                if doc.get("sampler", {}).get("process_split"):
                    for key in group[0]["resources"]:
                        if key.startswith(("desktop_", "children_")):
                            median, mad = gate.median_mad([r["resources"][key] for r in group])
                            case[prefix + key] = {"median": median, "mad": mad}
                if windows:
                    for key in ("initial_worker_open", "reopen_worker_open"):
                        case[prefix + key] = {k: statistics.median(r[key][k] for r in group) for k in group[0][key]}
        if "sampler" in doc:
            case["median_sample_ms"] = statistics.median(
                r["resources"]["collection_ns"] / r["resources"]["samples"] / 1e6 for r in current)
            for source, group in (("baseline", reference), ("candidate", current)):
                if source == "baseline" and baseline is None:
                    continue
                rates = [r["frame_cpu_percent"] for r in group if "frame_cpu_percent" in r]
                if rates:
                    median, mad = gate.median_mad(rates)
                    case[source + "_frame_cpu"] = {"runs": len(rates), "median": median, "mad": mad}
            if doc["sampler"].get("peak_details"):
                if baseline is not None:
                    case["baseline_rss_groups"] = resources.rss_groups(reference, windows=windows)
                case["candidate_rss_groups"] = resources.rss_groups(current, windows=windows)
            continue
        # The amount of analysis overlapping the fixed 60 frames varies. Report
        # its pooled p95 separately, without using it as a fixed-work gate.
        overlap, callbacks = zip(*(pair for r in current for pair in r["frames_us"][:r["analysis_frames"]]))
        case.update(cached_adoption_ms=statistics.median(r["cached_adoption_ms"] for r in current),
                    slowest_interval=slowest_interval(current),
                    analysis_over_budget=sum(interval * 60 > 1_000_000 for interval in overlap),
                    analysis_frames=len(overlap), analysis_interval_p95_ms=p95_ms(overlap),
                    analysis_ui_p95_ms=p95_ms(callbacks),
                    frames=len(current) * FRAMES,
                    over_budget=sum(pair[0] * 60 > 1_000_000 for r in current for pair in r["frames_us"]))
    return result


def table(result):
    def revision(build):
        return build["git_commit"][:12] + (" (dirty)" if build["worktree_dirty"] else "")

    prefix = revision(result["baseline"]) + " -> " if result["baseline"] else ""
    rounds = "round" if result["repeats"] == 1 else "rounds"
    print(f"{prefix}{revision(result['candidate'])}  |  {result['repeats']} {rounds}  |  {result['mode']} medians")
    print(result["display"]["renderer"], "|", result["display"]["version"])
    for name, case in result["fixtures"].items():
        if "median_sample_ms" in case:
            print(f"{name}  |  {case['median_sample_ms']:.2f} ms per process-tree sample")
            for source in ("baseline", "candidate"):
                if cpu := case.get(source + "_frame_cpu"):
                    print(f"  {source}  |  active tree CPU {cpu['median']:.2f}% of one logical CPU"
                          f"  |  MAD {cpu['mad']:.2f} points  |  {cpu['runs']}/{result['repeats']} runs")
                for group in case.get(source + "_rss_groups", []):
                    a, b = resources.memory_names(result["windows"])
                    first, second = ("working set", "private commit") if result["windows"] else ("RSS", "PSS")
                    print(f"  {source}  |  runs {group['runs']}  |  processes at peak {first} {group['processes']}"
                          f"  |  median {first} / {second} at that snapshot"
                          f"  {group[a+'_kib'] / 1024:.2f} / {group[b+'_kib'] / 1024:.2f} MiB")
        else:
            print(f"{name}  |  {case['analysis_over_budget']}/{case['analysis_frames']} over budget during analysis"
                  f" (p95 {case['analysis_interval_p95_ms']:.2f} ms, UI {case['analysis_ui_p95_ms']:.2f} ms)  |  "
                  f"{case['over_budget']}/{case['frames']} over 16.67 ms overall")
            slow = case["slowest_interval"]
            phase = "during" if slow["during_analysis"] else "after"
            print(f"  Longest interval {slow['interval_ms']:.2f} ms including {slow['ui_ms']:.2f} ms UI"
                  f" (round {slow['repeat']}, interval {slow['interval']}, started {phase} analysis)")
            print(f"  Cached lookup and adoption took {1000 * case['cached_adoption_ms']:.1f} µs")
            if "cached_through_adoption_ms" in case:
                timing = case["cached_through_adoption_ms"]
                print(f"  Cached navigation through adoption {1000 * timing['median']:.1f} µs"
                      f" (MAD {1000 * timing['mad']:.1f} µs)")
        if "host_busy_percent" in case:
            print("  Host CPU busy, min / median / max (%)", *case["host_busy_percent"])
            print(f"  Process creation at launch / reopen {case['initial_spawn_ms']['median']:.2f} /"
                  f" {case['reopen_spawn_ms']['median']:.2f} ms")
        if "initial_worker_open" in case:
            opened = case["initial_worker_open"]
            print(f"  Worker Open {opened['open_ms']:.2f} ms, engine {opened['engine_ms']:.2f} ms,"
                  f" duplicate image payload {opened['duplicate_bytes'] / 1024**2:.2f} MiB per worker")
            if "staged_bytes" in opened:
                print(f"  Snapshot payload during engine setup {opened['staged_bytes'] / 1024**2:.2f} MiB")
            if "registry_bytes" in opened:
                print(f"  Repacked registry {opened['registry_bytes'] / 1024**2:.2f} MiB,"
                      f" setup {opened['registry_ms']:.2f} ms")
        if "pre_window_opens" in case:
            print(f"  Open adopted before window handoff in {case['pre_window_opens']} runs")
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
            print(f"  {key:<24} {before}{metric['candidate']:10.2f}  MAD {metric['candidate_mad']:.2f}"
                  f"  {warning} {target}".rstrip())
    print(result["status"].upper())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, help="rounds per fixture, default 3 (9+ recommended)")
    parser.add_argument("--resources", action="store_true", help="sample memory and idle CPU instead of gating time")
    parser.add_argument("--large", action="store_true", help="also scan, save and reopen a 32 MiB mapped payload")
    parser.add_argument("--scale", action="store_true", help="include sparse and dense 8 MiB and sparse 32 MiB payloads")
    parser.add_argument("--revision", help="stage a trusted local Git revision using git archive")
    parser.add_argument("--with-hot-paths", action="store_true", help="also stage the release probes and worker client")
    parser.add_argument("--overlay-hot-paths", action="store_true",
                        help="copy only today's ignored tests into the temporary revision archive")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--baseline", type=Path, help="check the new measurement against this report")
    group.add_argument("--compare", nargs=2, type=Path, metavar=("BASE", "NEW"), help="offline comparison only")
    group.add_argument("--stage-build", type=Path, help="build and freeze a release executable in a new directory")
    group.add_argument("--pair", nargs=2, type=Path, metavar=("BASE", "NEW"),
                       help="alternate launches from two trusted local --stage-build directories")
    args = parser.parse_args()
    try:
        require(args.revision is None or (args.stage_build and args.revision.strip()),
                "--revision requires --stage-build and a trusted reference")
        require(not args.with_hot_paths or args.stage_build, "--with-hot-paths requires --stage-build")
        require(not args.overlay_hot_paths or args.with_hot_paths, "--overlay-hot-paths requires --with-hot-paths")
        if args.compare or args.stage_build:
            require(args.repeats is None and not args.resources and not args.large and not args.scale,
                    "workload options apply only when recording")
            if args.stage_build:
                stage(args.stage_build, args.revision, hot_paths=args.with_hot_paths, overlay=args.overlay_hot_paths)
                return 0
            before, after = map(load, args.compare)
        else:
            before = load(args.baseline) if args.baseline else None
            repeats = args.repeats if args.repeats is not None else before["repeats"] if before else 3
            require(not before or repeats == before["repeats"], "incompatible repeats")
            require(not before or not args.resources or "sampler" in before, "expected a resource baseline")
            scale = args.scale or bool(before and "medium" in before["inputs"])
            large = args.large or scale or bool(before and "large" in before["inputs"])
            require(not before or scale == ("medium" in before["inputs"]), "incompatible scale fixtures")
            require(not before or large == ("large" in before["inputs"]), "incompatible large fixture")
            reports = record(repeats, args.resources or bool(before and "sampler" in before),
                             SCALE_CASES if scale else LARGE_CASES if large else CASES, args.pair)
            if args.pair:
                before = reports[0]
            after = reports[-1]
        result = summary(after, before)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError, OverflowError, KeyError,
            tarfile.TarError) as error:
        print(f"Cannot benchmark desktop: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        table(result)
    return int(result["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main())
