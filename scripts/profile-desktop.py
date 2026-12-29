#!/usr/bin/env python3
"""Attribute native Linux listing latency and active frame intervals on the desktop fixtures."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
import time


# Use the exact workload and evidence checks of the latency gate. Keep the
# profiling build, its timings and its reports out of the regular comparison.
spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("benchmark-desktop.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
require = desktop.require
ROOT = desktop.ROOT
FRAME_PARTS = ("tessellate", "paint", "swap", "between_frames", "ui", "other")


def end(r):
    return r["start_us"] + r["elapsed_us"]


def single(rows, phase):
    matches = [r for r in rows if r["phase"] == phase]
    require(len(matches) == 1, f"expected one {phase}, got {len(matches)}")
    return matches[0]


def ordered(*spans):
    for a, b in zip(spans, spans[1:]):
        require(end(a) <= b["start_us"], f'out-of-order spans {a["phase"]} and {b["phase"]}')


def listing_parts(records, measured):
    """Partition launch to the listing marker. First UI can overlap worker work."""
    listing = single(records, "desktop_listing")
    # Worker IDs restart at one on project reopen. Join only within the first
    # launch and check the response reader belongs to that worker.
    early = [r for r in records if r["start_us"] <= listing["start_us"]]
    worker = single(early, "worker_start")
    require(worker["value"] > 0, "missing initial worker ID")
    result = {
        "before_worker": round(measured["listing_ms"] * 1000) - (listing["start_us"] - worker["start_us"]),
        "worker_start": worker["elapsed_us"],
    }
    previous = worker
    for operation in ("open", "graph"):
        request = single(early, operation)
        number = request["request"]
        require(number > 0, f"missing {operation} request ID")
        replies = [r for r in early if r["request"] == number]
        # Preflight identifies the request before the reader has entered
        # its trace context, so the scanner records that ID in value.
        scan = single([r for r in early if r["value"] == number], "reply_preflight_scan")
        parse = single(replies, "reply_parse")
        checked = single(replies, "reply_reader_validation")
        adopted = single(replies, "gui_reply_adoption")
        require(all(r.get("peer") == worker["value"] for r in (scan, parse, checked)),
                f"{operation} reply came from a different worker")
        ordered(previous, request, scan, parse, checked, adopted, listing)
        result[operation + "_dispatch"] = request["start_us"] - end(previous)
        result[operation + "_round_trip"] = scan["start_us"] - request["start_us"]
        result[operation + "_reader"] = end(checked) - scan["start_us"]
        result[operation + "_wait"] = adopted["start_us"] - end(checked)
        result[operation + "_adopt"] = adopted["elapsed_us"]
        previous = adopted
    result["after_graph"] = listing["start_us"] - end(previous)
    require(min(result.values()) >= 0 and sum(result.values()) == round(measured["listing_ms"] * 1000),
            "listing breakdown does not reconcile")
    return result


def rendering(records, measured):
    """Join submitted UI passes to native Glow scopes using monotonic time."""
    frames = sorted((r for r in records if r["phase"] == "render_frame"), key=lambda r: r["start_us"])
    require(frames, "missing Glow frame spans (use --features desktop-profile)")
    ordered(*frames)
    positions = {f["start_us"]: i for i, f in enumerate(frames)}
    phases = {"render_tessellate", "render_paint", "render_swap", "render_hidden", "gui_frame_cpu"}
    parts = sorted((r for r in records if r["phase"] in phases), key=lambda r: r["start_us"])
    ordered(*parts)

    def submission(marker):
        frame = single([f for f in frames if f["start_us"] <= marker["start_us"] < end(f)], "render_frame")
        work = [p for p in parts if frame["start_us"] <= p["start_us"] < end(frame)]
        # The window may be hidden during initial setup only.
        require(marker["phase"] == "desktop_first" or not any(p["phase"] == "render_hidden" for p in work),
                "window hidden or minimized during profiling")
        ui = [p for p in work if p["phase"] == "gui_frame_cpu"]
        require(ui and end(ui[-1]) <= marker["start_us"], "missing or late UI pass")
        tessellate = single(work, "render_tessellate")
        paint = single(work, "render_paint")
        swap = single(work, "render_swap")
        ordered(marker, tessellate, paint, swap)
        require(end(swap) <= end(frame), "swap extends beyond Glow frame")
        return frame, sum(p["elapsed_us"] for p in ui), tessellate, paint, swap

    # The interval runs from one completed UI pass to the next. It includes
    # the previous pass's render work and the next pass's UI callbacks.
    active = [r for r in records if r["phase"] == "desktop_active"]
    require(len(active) == len(measured["frames_us"]) + 1, "unmatched frame markers")
    steps = [submission(r) for r in active]
    samples = []
    for a, b, (interval, ui) in zip(steps, steps[1:], measured["frames_us"]):
        frame, _, tessellate, paint, swap = a
        following, callbacks = b[:2]
        require(positions[following["start_us"]] == positions[frame["start_us"]] + 1,
                "missing or skipped native frame")
        require(callbacks == ui, "UI time belongs to a different frame")
        gap = following["start_us"] - end(frame)
        times = [tessellate["elapsed_us"], paint["elapsed_us"], swap["elapsed_us"], gap, ui]
        times.append(interval - sum(times))
        require(min(times) >= 0, "frame breakdown does not reconcile")
        samples.append(times)

    # Buffer swap return is the last boundary we can observe in this process.
    tails = {}
    milestone_parts = {}
    for name in ("first", "listing", "code", "cached_end"):
        marker = single(records, "desktop_" + name)
        _, _, tessellate, paint, swap = submission(marker)
        tails[name] = end(swap) - marker["start_us"]
        milestone_parts[name] = {
            "tessellate": tessellate["elapsed_us"], "paint": paint["elapsed_us"], "swap": swap["elapsed_us"],
        }
    return {"to_swap_return_us": tails, "milestone_parts_us": milestone_parts, "frame_parts_us": samples}


def profile(records, measured):
    parts = listing_parts(records, measured)
    render = rendering(records, measured)
    first = single(records, "desktop_first")["start_us"]
    first_swap = first + render["to_swap_return_us"]["first"]
    listing = single(records, "desktop_listing")["start_us"]
    sent = single([r for r in records if r["start_us"] <= listing], "open")["start_us"]
    overlap = max(0, min(first_swap, sent + parts["open_round_trip"]) - max(first, sent))
    return {"listing_parts_us": parts, "open_during_first_render_us": overlap, **render}


def build():
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target/desktop-profile/build")).resolve()
    output = desktop.command("cargo", "+1.98.1", "build", "--release", "--locked", "--bin", "ghidra-rust",
                             "--features", "desktop-profile", "--target-dir", target,
                             "--message-format=json-render-diagnostics")
    artifacts = [r for r in map(json.loads, output.splitlines()) if r.get("executable")
                 and r.get("target", {}).get("name") == "ghidra-rust"]
    require(len(artifacts) == 1 and not artifacts[0]["profile"]["debug_assertions"]
            and sorted(artifacts[0]["features"]) == ["capture", "desktop-profile", "performance"],
            "expected a release desktop-profile build")
    return Path(artifacts[0]["executable"])


def run(executable, binary, identity, directory):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GHIDRA_RUST_")
               and k not in ("WAYLAND_DISPLAY", "WAYLAND_SOCKET")}
        env.update(GHIDRA_RUST_BENCH_DESKTOP=identity["input_sha256"], GHIDRA_RUST_PERF_DIR=tmp,
                   XDG_CONFIG_HOME=tmp, XDG_DATA_HOME=tmp, TMPDIR=tmp, XDG_CACHE_HOME=str(directory / "cache"))
        start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        with subprocess.Popen([executable, binary], cwd=tmp, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                out, err = child.communicate(timeout=desktop.TIMEOUT)
            except BaseException:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.communicate()
                raise
        stop = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        require(child.returncode == 0, f"desktop exited {child.returncode}: {err[-2000:].decode(errors='replace')}")
        files = list(Path(tmp).glob("trace-*.jsonl"))
        require(len(files) == 1, "expected exactly one desktop trace")
        records, partial = desktop.trace.read_trace(files[0])
        require(not partial and desktop.digest(binary) == identity["input_sha256"],
                "truncated trace or changed fixture")
        measured = desktop.measure_trace(records, child.pid, start, stop)
        return {**json.loads(out), **measured, **profile(records, measured)}


def summarize(rows):
    """Independent medians for launch milestones, pooled samples for frame composition."""
    def median_ms(values):
        return statistics.median(values) / 1000

    parts = {name: median_ms(r["listing_parts_us"][name] for r in rows)
             for name in rows[0]["listing_parts_us"]}
    milestones = {}
    for marker, metric in (("first", "startup_ms"), ("listing", "listing_ms"),
                           ("code", "first_code_ms"), ("cached_end", "cached_ms")):
        milestones[marker] = {
            "ui_ms": statistics.median(r[metric] for r in rows),
            "swap_return_ms": statistics.median(r[metric] + r["to_swap_return_us"][marker] / 1000 for r in rows),
        }
    samples = [s for r in rows for s in r["frame_parts_us"]]
    slow = desktop.slowest_interval(rows)
    run = next(r for r in rows if r["repeat"] == slow["repeat"])
    breakdown = run["frame_parts_us"][slow["interval"] - 1]
    slow["parts_ms"] = {name: us / 1000 for name, us in zip(FRAME_PARTS, breakdown)}
    over = [s for s in samples if 60 * sum(s) > 1_000_000]
    totals = [sum(s) for s in samples]
    components = {}
    for i, name in enumerate(FRAME_PARTS):
        durations = [s[i] for s in samples]
        components[name] = {
            "median_ms": median_ms(durations), "p95_ms": desktop.p95_ms(durations),
            "share_percent": 100 * sum(durations) / sum(totals),
            "over_budget_share_percent": 100 * sum(s[i] for s in over) / sum(map(sum, over)) if over else None,
        }
    return {"listing_parts_ms": parts, "milestones": milestones, "frames": len(samples),
            "slowest_interval": slow,
            "open_during_first_render_ms": median_ms(r["open_during_first_render_us"] for r in rows),
            "over_budget": len(over), "interval_p95_ms": desktop.p95_ms(totals), "frame_parts": components}


def record(repeats):
    require(sys.platform == "linux" and platform.machine() == "x86_64" and os.environ.get("DISPLAY"),
            "profiling requires Linux x86-64 with an X11 display")
    require(1 <= repeats <= 20, "use 1–20 repetitions")
    exe = build()
    directory = ROOT / "target/desktop-profile"
    directory.mkdir(parents=True, exist_ok=True)
    report = {
        "document_type": "linux_desktop_profile", "schema_version": 1, "repeats": repeats,
        "git_commit": desktop.command("git", "rev-parse", "HEAD"),
        "worktree_dirty": bool(desktop.command("git", "status", "--porcelain")),
        "executable_sha256": desktop.digest(exe),
        "harness_sha256": hashlib.sha256("".join(desktop.digest(p) for p in (
            Path(__file__), Path(desktop.__file__), ROOT / "src/app/desktop_benchmark.rs",
            ROOT / "src/desktop_profile.rs")).encode()).hexdigest(),
        "graphics_settings": {k: os.environ[k] for k in (
            "LIBGL_ALWAYS_SOFTWARE", "LP_NUM_THREADS", "GALLIUM_DRIVER", "vblank_mode") if k in os.environ},
        "kernel": platform.release(), "gcc": desktop.command("gcc", "--version"),
        "rustc": desktop.command("rustc", "+1.98.1", "-vV"),
        "cpu_model": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                          if line.startswith("model name")),
        "frame_parts": FRAME_PARTS, "runs": [],
    }
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        folder = Path(tmp)
        fixtures = {name: desktop.fixture(folder, name) for name in desktop.CASES}
        report["inputs"] = {name: identity for name, (_, identity) in fixtures.items()}
        proofs = {}
        for repeat in range(repeats + 1):
            for name, (binary, identity) in fixtures.items():
                if not repeat and name != desktop.CASES[0]:
                    continue
                print(f"{name} {repeat}/{repeats}" if repeat else "Warming up desktop", file=sys.stderr)
                row = run(exe, binary, identity, folder)
                for key in ("display", "engine_fingerprint", "logical_cpus_available"):
                    value = row.pop(key)
                    require(report.setdefault(key, value) == value, f"{key} changed during profiling")
                proof = row["evidence"]
                marker = identity["marker"]
                require(proof["function"] == identity["branch"] and proof["selected"] > proof["function"]
                        and proof["functions"] > (1024 if name == "expanded" else 0)
                        and proof["name_bytes"] > 0 and proof["memory_bytes"] > (2097152 if name == "expanded" else 0)
                        and proof["memory_hits"] == [[marker + 1, 6], [marker + 8, 6]]
                        and proofs.setdefault(name, proof) == proof, f"{name}: incorrect or changed results")
                if repeat:
                    report["runs"].append(dict(row, fixture=name, repeat=repeat))
    require(desktop.digest(exe) == report["executable_sha256"], "executable changed during profiling")
    report["summary"] = {name: summarize([r for r in report["runs"] if r["fixture"] == name])
                         for name in desktop.CASES}
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, prefix="profile-", suffix=".json",
                                     encoding="utf-8", delete=False) as file:
        json.dump(report, file, allow_nan=False)
        file.write("\n")
    print(f"Desktop profile: {file.name}", file=sys.stderr)
    return report


def table(report):
    unit = "round" if report["repeats"] == 1 else "rounds"
    print(f'{report["display"]["renderer"]}  |  {report["repeats"]} {unit} per fixture  |  diagnostic only')
    for name, case in report["summary"].items():
        print(f"{name}  |  medians in ms          UI pass    swap return")
        for key, m in case["milestones"].items():
            print(f'  {key:28} {m["ui_ms"]:9.3f}   {m["swap_return_ms"]:12.3f}')
        print("  Launch to listing (independent medians in ms)")
        for key, value in case["listing_parts_ms"].items():
            print(f"  {key:28} {value:9.3f}")
        print(f'  Open during first render     {case["open_during_first_render_ms"]:9.3f} ms of overlap')
        print(f'  {case["frames"]} intervals  |  p95 {case["interval_p95_ms"]:.3f} ms'
              f'  |  {case["over_budget"]} over 16.67 ms')
        slow = case["slowest_interval"]
        phase = "during" if slow["during_analysis"] else "after"
        print(f"  Longest interval {slow['interval_ms']:.3f} ms"
              f" (round {slow['repeat']}, interval {slow['interval']}, started {phase} analysis)")
        print("  Frame part                    median ms     p95 ms    time share    longest interval ms")
        for key, m in case["frame_parts"].items():
            print(f'  {key:28} {m["median_ms"]:10.3f} {m["p95_ms"]:10.3f} {m["share_percent"]:11.1f}%'
                  f' {slow["parts_ms"][key]:22.3f}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3, help="rounds per fixture, 9+ recommended")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args()
    try:
        report = record(args.repeats)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError, OverflowError, KeyError) as error:
        print(f"Cannot profile desktop: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report["summary"], indent=2, allow_nan=False))
    else:
        table(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
