#!/usr/bin/env python3
"""Attribute Windows and Linux listing latency and active frame intervals on the desktop fixtures."""

import argparse
from functools import partial
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile


# Use the exact workload and evidence checks of the latency gate. Keep the
# profiling build, its timings and its reports out of the regular comparison.
spec = importlib.util.spec_from_file_location("desktop", Path(__file__).with_name("benchmark-desktop.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
require = desktop.require
ROOT = desktop.ROOT
FRAME_PARTS = ("tessellate", "paint", "swap", "between_frames", "ui", "other")
APP_PARTS = ("discovery", "other_ui", "outside_ui")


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


def application_frames(records, measured):
    """Use only application scopes. Never infer a swap time from the gaps."""
    active = [r for r in records if r["phase"] == "desktop_active"]
    require(len(active) == len(measured["frames_us"]) + 1, "unmatched active frame count")
    parts = sorted((r for r in records if r["phase"] in ("gui_frame_cpu", "gui_discovery_install_filter")),
                   key=lambda r: r["start_us"])
    samples = []
    for a, b, (elapsed, cpu) in zip(active, active[1:], measured["frames_us"]):
        work = [r for r in parts if a["start_us"] <= r["start_us"] < b["start_us"]]
        callbacks = [r for r in work if r["phase"] == "gui_frame_cpu"]
        installs = [r for r in work if r["phase"] == "gui_discovery_install_filter"]
        ordered(a, *callbacks, b)
        ordered(a, *installs, b)
        require(elapsed == b["start_us"] - a["start_us"] and callbacks
                and sum(r["elapsed_us"] for r in callbacks) == cpu,
                "active interval and UI callback times disagree")
        require(all(any(ui["start_us"] <= r["start_us"] and end(r) <= end(ui) for ui in callbacks)
                    for r in installs), "discovery publication outside a UI callback")
        publication = sum(r["elapsed_us"] for r in installs)
        samples.append([publication, cpu - publication, elapsed - cpu])
    return {"frame_parts_us": samples}


def discovery_traffic(records, worker):
    """Count validated progress frames, excluding each terminal reply."""
    requests = {r["request"]: r for r in records if r["phase"] == "discover"}
    require(len(requests) == sum(r["phase"] == "discover" for r in records)
            and all(n > 0 for n in requests), "ambiguous discovery request")
    replies = {n: [] for n in requests}
    terminal = {n: [] for n in requests}
    for r in records:
        n = r.get("request")
        if n not in requests:
            continue
        if r["phase"] == "reply_reader_validation":
            require(r.get("peer") == worker, "discovery reply came from a different worker")
            replies[n].append(r)
        elif r["phase"] == "gui_reply_adoption":
            terminal[n].append(r)
    counts = []
    for n, request in requests.items():
        # Every discovery reports at least Seeds and Publish. The UI emits
        # one adoption span, for the final result, and none for progress.
        require(len(replies[n]) >= 3, "missing discovery replies")
        adopted = single(terminal[n], "gui_reply_adoption")
        ordered(request, *sorted(replies[n], key=lambda r: r["start_us"]), adopted)
        counts.append(len(replies[n]) - 1)
    return counts


def profile(records, measured, *, application_only=False):
    parts = listing_parts(records, measured)
    first = single(records, "desktop_first")["start_us"]
    initial_ui = [r for r in records if r["phase"] == "gui_frame_cpu" and r["start_us"] <= first]
    require(initial_ui and all(end(r) <= first for r in initial_ui), "missing or incomplete initial UI")
    first_draw = min(r["start_us"] for r in initial_ui)
    listing = single(records, "desktop_listing")["start_us"]
    sent = single([r for r in records if r["start_us"] <= listing], "open")["start_us"]
    # Launch can overlap window creation. A validated reply can sit in the
    # queue before the first UI pass has a chance to adopt it.
    ready = sent + parts["open_round_trip"] + parts["open_reader"]
    queued = min(parts["open_wait"], max(0, first - ready))
    adopted = ready + parts["open_wait"] + parts["open_adopt"]
    graph_markers = [r for r in records if r["phase"] == "gui_launch_graph_early"]
    if graph_markers:
        marker = single(graph_markers, "gui_launch_graph_early")
        graph = single([r for r in records if r["start_us"] <= listing], "graph")
        graph_ready = graph["start_us"] + parts["graph_round_trip"] + parts["graph_reader"]
        graph_adopt = graph_ready + parts["graph_wait"]
        require(any(max(r["start_us"], graph_ready) <= marker["start_us"] <= graph_adopt
                    and graph_adopt + parts["graph_adopt"] <= end(r) for r in initial_ui),
                "early graph must be ready before adoption in the initial callback")
    cached = single(records, "desktop_cached_end")
    redraws = [r for r in records if r["phase"] == "gui_cached_redraw" and r["start_us"] <= cached["start_us"]]
    if redraws:
        begin = single(records, "desktop_cached_begin")
        redraw = single(redraws, "gui_cached_redraw")
        require(begin["value"] == redraw["value"] == cached["value"], "cached redraw address changed")
        callbacks = [r for r in records if r["phase"] == "gui_frame_cpu"
                     and redraw["start_us"] <= r["start_us"] <= cached["start_us"]]
        require(callbacks, "cached redraw lacks a new UI pass")
        ordered(begin, redraw, *sorted(callbacks, key=lambda r: r["start_us"]), cached)
    frames = [r["start_us"] for r in records if r["phase"] == "desktop_active"]
    finished = single(records, "desktop_text_begin")["start_us"]
    require(frames and frames[-1] <= finished, "missing or late active frames")
    discovery = [r for r in records if frames[0] <= r["start_us"] < finished]
    early = sum(r["phase"] == "gui_discovery_early_dispatch" for r in discovery)
    batches = sum(r["phase"] == "gui_discovery_early_batch" for r in discovery)
    attempts = sum(r["phase"] == "gui_discovery_install_filter" for r in discovery)
    require(early <= attempts, "maintenance dispatch without a discovery installation")
    require(batches <= early, "early batch without a matching dispatch")
    worker = single([r for r in records if r["start_us"] <= listing], "worker_start")["value"]
    progress = discovery_traffic(discovery, worker)
    result = {"listing_parts_us": parts, "open_queued_before_first_us": queued,
              "first_ui_us": first - first_draw, "open_adopted_before_draw": adopted <= first_draw,
              "graph_adopted_during_launch": bool(graph_markers),
              "cached_redraw": bool(redraws),
              "discovery_progress_per_request": progress,
              "discovery_install_attempts": attempts, "early_dispatches": early,
              "early_discovery_batches": batches}
    if application_only:
        return {**result, **application_frames(records, measured)}
    render = rendering(records, measured)
    first_swap = first + render["to_swap_return_us"]["first"]
    overlap = max(0, min(first_swap, sent + parts["open_round_trip"]) - max(first, sent))
    return {**result, "open_during_first_render_us": overlap, **render}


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


def summarize(rows, *, application_only=False):
    """Independent medians for launch milestones, pooled samples for frame composition."""
    def median_ms(values):
        return statistics.median(values) / 1000

    parts = {name: median_ms(r["listing_parts_us"][name] for r in rows)
             for name in rows[0]["listing_parts_us"]}
    milestones = {}
    for marker, metric in (("first", "startup_ms"), ("listing", "listing_ms"),
                           ("code", "first_code_ms"), ("cached_end", "cached_ms")):
        milestones[marker] = {"ui_ms": statistics.median(r[metric] for r in rows)}
        if not application_only:
            milestones[marker]["swap_return_ms"] = statistics.median(
                r[metric] + r["to_swap_return_us"][marker] / 1000 for r in rows)
    labels = APP_PARTS if application_only else FRAME_PARTS
    samples = [s for r in rows for s in r["frame_parts_us"]]
    slow = desktop.slowest_interval(rows)
    run = next(r for r in rows if r["repeat"] == slow["repeat"])
    breakdown = run["frame_parts_us"][slow["interval"] - 1]
    require(all(len(s) == len(labels) for s in samples), "incorrect profile scope count")
    slow["parts_ms"] = {name: us / 1000 for name, us in zip(labels, breakdown)}
    overlap = [s for r in rows for s in r["frame_parts_us"][:r["analysis_frames"]]]
    result = {"listing_parts_ms": parts, "milestones": milestones, "slowest_interval": slow,
              "first_ui_ms": median_ms(r["first_ui_us"] for r in rows),
              "open_adopted_before_draw": sum(r["open_adopted_before_draw"] for r in rows),
              "graphs_adopted_during_launch": sum(r["graph_adopted_during_launch"] for r in rows),
              "cached_redraws": sum(r["cached_redraw"] for r in rows),
              "open_queued_before_first_ms": median_ms(r["open_queued_before_first_us"] for r in rows),
              "discovery_install_attempts": sum(r["discovery_install_attempts"] for r in rows),
              "early_dispatches": sum(r["early_dispatches"] for r in rows),
              "early_discovery_batches": sum(r["early_discovery_batches"] for r in rows),
              "discovery_requests": sum(len(r["discovery_progress_per_request"]) for r in rows),
              "discovery_progress": sum(sum(r["discovery_progress_per_request"]) for r in rows),
              "during_analysis": frame_distribution(overlap, labels), **frame_distribution(samples, labels)}
    if not application_only:
        result["open_during_first_render_ms"] = median_ms(r["open_during_first_render_us"] for r in rows)
    return result


def frame_distribution(samples, labels):
    require(samples, "missing profiled frame intervals")
    over = [s for s in samples if 60 * sum(s) > 1_000_000]
    totals = [sum(s) for s in samples]
    components = {}
    for i, name in enumerate(labels):
        durations = [s[i] for s in samples]
        components[name] = {
            "median_ms": statistics.median(durations) / 1000, "p95_ms": desktop.p95_ms(durations),
            "share_percent": 100 * sum(durations) / sum(totals),
            "over_budget_share_percent": 100 * sum(s[i] for s in over) / sum(map(sum, over)) if over else None,
        }
    return {"frames": len(samples), "over_budget": len(over), "interval_p95_ms": desktop.p95_ms(totals),
            "frame_parts": components}


def profile_build(application_only, staged):
    if staged is not None:
        require(application_only, "a staged benchmark build requires --application-only")
        return desktop.staged(staged)
    if application_only:
        return desktop.build_info()
    exe = build()
    return exe, {
        "git_commit": desktop.command("git", "rev-parse", "HEAD"),
        "worktree_dirty": bool(desktop.command("git", "status", "--porcelain")),
        "executable_sha256": desktop.digest(exe),
        "rustc": desktop.command("rustc", "+1.98.1", "-vV"),
    }


def record(repeats, cases=desktop.CASES, *, application_only=False, staged=None):
    desktop.require_native_desktop()
    require(1 <= repeats <= 20, "use 1–20 repetitions")
    exe, meta = profile_build(application_only, staged)
    directory = ROOT / "target/desktop-profile"
    directory.mkdir(parents=True, exist_ok=True)
    report = {
        "document_type": "windows_desktop_profile" if desktop.WINDOWS else "linux_desktop_profile",
        "schema_version": 2, "repeats": repeats, **desktop.host(),
        "git_commit": meta["git_commit"], "worktree_dirty": meta["worktree_dirty"],
        "executable_sha256": meta["executable_sha256"], "staged": staged is not None,
        "harness_sha256": hashlib.sha256("".join((
            desktop.protocol_hash(), desktop.digest(Path(__file__)),
            desktop.digest(ROOT / "src/desktop_profile.rs"))).encode()).hexdigest(),
        "graphics_settings": {k: os.environ[k] for k in (
            "LIBGL_ALWAYS_SOFTWARE", "LP_NUM_THREADS", "GALLIUM_DRIVER", "vblank_mode") if k in os.environ},
        "rustc": meta["rustc"],
        "application_only": application_only,
        "frame_parts": APP_PARTS if application_only else FRAME_PARTS, "runs": [],
    }
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        folder = Path(tmp)
        fixtures = {name: desktop.fixture(folder, name) for name in cases}
        report["inputs"] = {name: identity for name, (_, identity) in fixtures.items()}
        proofs = {}
        observer = partial(profile, application_only=application_only)
        for repeat in range(repeats + 1):
            for name, (binary, identity) in fixtures.items():
                if not repeat and name != cases[0]:
                    continue
                print(f"{name} {repeat}/{repeats}" if repeat else "Warming up desktop", file=sys.stderr)
                row = desktop.run_desktop(exe, binary, identity, folder, profiler=observer)
                for key in ("display", "engine_fingerprint", "logical_cpus_available"):
                    value = row.pop(key)
                    require(report.setdefault(key, value) == value, f"{key} changed during profiling")
                proof = row["evidence"]
                desktop.validate_evidence(proof, name, identity)
                require(row["cached_main"] == identity["main"] and proofs.setdefault(name, proof) == proof,
                        f"{name}: incorrect or changed results")
                if repeat:
                    report["runs"].append(dict(row, fixture=name, repeat=repeat))
    require(desktop.digest(exe) == report["executable_sha256"], "executable changed during profiling")
    report["summary"] = {name: summarize([r for r in report["runs"] if r["fixture"] == name],
                                         application_only=application_only)
                         for name in cases}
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
        extra = "" if report["application_only"] else "    swap return"
        print(f"{name}  |  medians in ms          UI pass{extra}")
        for key, m in case["milestones"].items():
            swap = f'   {m["swap_return_ms"]:12.3f}' if "swap_return_ms" in m else ""
            print(f'  {key:28} {m["ui_ms"]:9.3f}{swap}')
        print("  Launch to listing (independent medians in ms)")
        for key, value in case["listing_parts_ms"].items():
            print(f"  {key:28} {value:9.3f}")
        if "open_during_first_render_ms" in case:
            print(f'  Open during first render     {case["open_during_first_render_ms"]:9.3f} ms of overlap')
        print(f'  Open queued before first UI {case["open_queued_before_first_ms"]:10.3f} ms within open_wait')
        print(f'  First callback start to marker {case["first_ui_ms"]:10.3f} ms'
              f'  |  Open adopted before drawing {case["open_adopted_before_draw"]} times')
        print(f'  Graphs adopted in first callback {case["graphs_adopted_during_launch"]}')
        print(f'  Cached switches granted an extra layout pass {case["cached_redraws"]}')
        print(f'  Discovery installation attempts {case["discovery_install_attempts"]}'
              f'  |  requests before rendering {case["early_dispatches"]}'
              f'  |  of which discovery batches {case["early_discovery_batches"]}')
        print(f'  Discovery progress messages {case["discovery_progress"]}'
              f' over {case["discovery_requests"]} requests')
        analysis = case["during_analysis"]
        print(f'  During analysis  |  {analysis["frames"]} intervals  |  p95 {analysis["interval_p95_ms"]:.3f} ms'
              f'  |  {analysis["over_budget"]} over 16.67 ms')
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
    parser.add_argument("--large", action="store_true", help="also profile a 32 MiB mapped payload")
    parser.add_argument("--application-only", action="store_true",
                        help="use the ordinary benchmark features without renderer tracing")
    parser.add_argument("--staged", type=Path, help="profile a trusted --stage-build directory with --application-only")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args()
    try:
        report = record(args.repeats, desktop.LARGE_CASES if args.large else desktop.CASES,
                        application_only=args.application_only, staged=args.staged)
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
