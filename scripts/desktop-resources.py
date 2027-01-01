"""Native process-tree measurements. Keep the memory observer out of timing runs."""

import importlib.util
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time
from typing import NamedTuple


PERIOD_MS = 50
LIMITS = {name: (0.10, 4096) for name in (
    "peak_rss_kib", "peak_pss_kib", "loaded_pss_kib", "closed_pss_kib")}
LIMITS["idle_cpu_percent"] = (0.25, 0.5)  # percentage points of one logical CPU
WINDOWS_LIMITS = {k.replace("rss", "working_set").replace("pss", "private"): v
                  for k, v in LIMITS.items()}

if sys.platform == "win32":
    spec = importlib.util.spec_from_file_location("win", Path(__file__).with_name("windows-resources.py"))
    win = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(win)


def cpu_times():
    if sys.platform == "win32":
        return win.cpu_times()
    with Path("/proc/stat").open("rb") as stream:
        # Omit guest time, already part of user and nice. Count iowait as idle.
        values = list(map(int, stream.readline().split()[1:9]))
    return sum(values), sum(values[3:5])


def busy_percent(before, after):
    total, idle = (b - a for a, b in zip(before, after))
    if not 0 <= idle <= total or not total:
        raise ValueError("system CPU counters unavailable or reset")
    return round(100 * (total - idle) / total, 2)


class Sample(NamedTuple):
    phase: str
    start: int
    end: int
    ticks: dict
    rss: int
    pss: int


def stat(pid):
    # comm can contain spaces, arbitrary bytes and ')'. Everything after
    # the final ')' starts at field 3. Include CPU of already reaped children.
    try:
        parts = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    if parts[0] in (b"Z", b"X"):
        return None
    return int(parts[1]), int(parts[19]), sum(map(int, parts[11:15]))


def sample(root, phase):
    start = time.monotonic_ns()
    # Parent IDs also work without CONFIG_PROC_CHILDREN. Read memory only
    # for the measured tree, checking birth ticks before and after each read.
    children = {}
    with os.scandir("/proc") as entries:
        for count, entry in enumerate(entries):
            if count >= 65536:
                raise ValueError("too many /proc entries to sample")
            if entry.name.isdigit() and (state := stat(entry.name)):
                children.setdefault(state[0], []).append((int(entry.name), state[1]))
    pending = [(root, None)]
    ticks = {}
    rss = pss = 0
    while pending:
        pid, birth = pending.pop()
        state = stat(pid)
        if not state or (birth is not None and birth != state[1]):
            continue
        key = (pid, state[1])
        if key in ticks or len(ticks) >= 64:
            raise ValueError("unexpected desktop process tree")
        try:
            lines = Path(f"/proc/{pid}/smaps_rollup").read_bytes().splitlines()
        except FileNotFoundError:
            if (current := stat(pid)) and current[:2] == state[:2]:
                raise ValueError("smaps_rollup unavailable for a live desktop process") from None
            continue
        except ProcessLookupError:
            continue
        after = stat(pid)
        if not after or after[:2] != state[:2]:
            continue
        selected = (line.split() for line in lines if line.startswith((b"Rss:", b"Pss:")))
        sizes = {k: int(v) for k, v, unit in selected if unit == b"kB"}
        rss += sizes[b"Rss:"]
        pss += sizes[b"Pss:"]
        ticks[key] = after[2]
        pending.extend(children.get(pid, ()))
    return Sample(phase, start, time.monotonic_ns(), ticks, rss, pss)


def native_sample(pid, phase):
    return win.sample(pid, phase) if sys.platform == "win32" else sample(pid, phase)


def check_exit(samples, root):
    # An orphan would no longer be a child of the measured root.
    for pid, birth in {key for s in samples for key in s.ticks if key[0] != root}:
        state = win.stat(pid) if sys.platform == "win32" else stat(pid)
        if state and state[0 if sys.platform == "win32" else 1] == birth:
            raise ValueError("measured descendant still running after exit")


def observe(child, timeout, ready):
    deadline = time.monotonic() + timeout
    samples = []
    phase, wait = "active", PERIOD_MS / 1000
    while True:
        try:
            child.wait(timeout=min(wait, max(0, deadline - time.monotonic())))
            check_exit(samples, child.pid)
            return samples
        except subprocess.TimeoutExpired:
            if time.monotonic() >= deadline:
                raise
            # The desktop prints the verified result once, then remains open
            # for seven seconds. Leave one second for rendering to settle.
            if phase == "active" and ready():
                phase, wait = "start", 1.0
                continue
        samples.append(native_sample(child.pid, phase))
        if phase == "start":
            phase, wait = "end", 5.0
        elif phase == "end":
            phase, wait = "closing", PERIOD_MS / 1000


def peaks(samples, resident, other):
    """Contemporaneous sums. The two peaks need not coincide."""
    result = {}
    for key, secondary in ((resident, other), (other, resident)):
        peak = max(samples, key=lambda s: getattr(s, key))
        result.update({f"peak_{key}_kib": getattr(peak, key),
                       f"processes_at_peak_{key}": len(peak.ticks),
                       f"{secondary}_at_peak_{key}_kib": getattr(peak, secondary)})
    return result


def windows_breakdown(samples, loaded):
    # Split each tree peak at the observation that actually produced it.
    # Adding independent per-process maxima invents a peak that need never exist.
    result = {}
    for name, sample in (("loaded", loaded),
                         ("peak_private", max(samples, key=lambda s: s.private)),
                         ("peak_working_set", max(samples, key=lambda s: s.working_set))):
        for metric in ("working_set", "private"):
            root = getattr(sample, "root_" + metric)
            result[f"desktop_{metric}_at_{name}_kib"] = root
            result[f"children_{metric}_at_{name}_kib"] = getattr(sample, metric) - root
    return result


def memory_names(windows):
    return ("working_set", "private") if windows else ("rss", "pss")


def frame_cpu(samples, events, origin, pid):
    """Measure the stable process tree inside the scripted active-frame window."""
    frames = [r["start_us"] for r in events if r["phase"] == "desktop_active"]
    if len(frames) < 2:
        return None
    workers = [r["value"] for r in events if r["phase"] == "worker_start" and r["start_us"] <= frames[0]]
    start, stop = (origin + 1000 * t for t in (frames[0], frames[-1]))
    window = [s for s in samples if s.phase == "active" and start <= s.start < s.end <= stop]
    # No extra polling. Short runs and process turnover cannot establish
    # a rate for the same desktop, worker and any sandbox helpers.
    if len(workers) != 1 or len(window) < 3:
        return None
    first, last = window[0], window[-1]
    elapsed = last.end - first.end
    processes = {p for p, _ in first.ticks}
    if (elapsed < 100_000_000 or len(processes) != len(first.ticks)
            or not {pid, workers[0]} <= processes):
        return None
    for a, b in zip(window, window[1:]):
        if (a.end > b.start or a.ticks.keys() != b.ticks.keys()
                or any(b.ticks[k] < v for k, v in a.ticks.items())):
            return None
    return {"ticks": sum(last.ticks.values()) - sum(first.ticks.values()), "duration_ns": elapsed,
            "samples": len(window), "processes": len(processes)}


def summarize(samples, events, pid, *, windows=False):
    def marker(phase):
        event, = (r for r in events if r["phase"] == phase)
        return event

    # Align the system-wide clock with the desktop trace.
    first = marker("desktop_first")
    origin = first["value"] - 1000 * first["start_us"]
    opened, idle_end, closed = (origin + 1000 * marker(k)["start_us"] for k in (
        "desktop_verified", "resource_idle_end", "resource_closed"))
    start, = (s for s in samples if s.phase == "start")
    end, = (s for s in samples if s.phase == "end")
    if not (opened + 900_000_000 <= start.start < start.end < end.start < end.end < idle_end <= closed
            and end.start - start.end >= 4_999_000_000 and start.ticks.keys() == end.ticks.keys()
            and all(end.ticks[k] >= v for k, v in start.ticks.items())
            and len(start.ticks) >= 2 and any(p == pid for p, _ in start.ticks)):
        raise ValueError("incomplete idle interval or changed worker tree")
    released = [s for s in samples if s.start >= closed + 500_000_000 and s.ticks]
    root = {k for k in start.ticks if k[0] == pid}
    if not released or any(s.ticks.keys() != root for s in released):
        raise ValueError("no stable desktop-only memory sample after close")
    active = [s for s in samples if s.phase == "active" and len(s.ticks) >= 2]
    if len(active) < 2:
        raise ValueError("no active desktop and worker samples")
    resident, other = memory_names(windows)
    return {
        **peaks(samples, resident, other),
        **(windows_breakdown(samples, start) if windows else {}),
        "frame_cpu": frame_cpu(samples, events, origin, pid),
        f"loaded_{other}_kib": getattr(start, other),
        f"closed_{other}_kib": getattr(released[0], other),
        "idle_processes": len(start.ticks), "idle_ticks": sum(end.ticks.values()) - sum(start.ticks.values()),
        "idle_ns": end.end - start.end, "samples": len(samples), "active_samples": len(active),
        "collection_ns": sum(s.end - s.start for s in samples),
    }


def rss_groups(rows, *, windows=False):
    resident, other = memory_names(windows)
    groups = {}
    for row in rows:
        data = row["resources"]
        groups.setdefault(data[f"processes_at_peak_{resident}"], []).append(data)
    return [{"processes": count, "runs": len(group),
             f"{resident}_kib": statistics.median(r[f"peak_{resident}_kib"] for r in group),
             f"{other}_kib": statistics.median(r[f"{other}_at_peak_{resident}_kib"] for r in group)}
            for count, group in sorted(groups.items())]
