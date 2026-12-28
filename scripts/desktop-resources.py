"""Optional Linux desktop process-tree samples. Keep these out of timing runs."""

import os
from pathlib import Path
import statistics
import subprocess
import time
from typing import NamedTuple


PERIOD_MS = 50
LIMITS = {name: (0.10, 4096) for name in (
    "peak_rss_kib", "peak_pss_kib", "loaded_pss_kib", "closed_pss_kib")}
LIMITS["idle_cpu_percent"] = (0.25, 0.5)  # percentage points of one logical CPU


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


def observe(child, timeout):
    deadline = time.monotonic() + timeout
    samples = []
    phase, wait = "active", PERIOD_MS / 1000
    while True:
        try:
            output, error = child.communicate(timeout=min(wait, max(0, deadline - time.monotonic())))
            # A worker reparented on close would vanish from the root's
            # sample. Check all observed identities after desktop exit too.
            for pid, birth in {key for s in samples for key in s.ticks if key[0] != child.pid}:
                state = stat(pid)
                if state and state[1] == birth:
                    raise ValueError("desktop descendant still running after exit")
            return output, error, samples
        except subprocess.TimeoutExpired as exc:
            if time.monotonic() >= deadline:
                raise
            # The desktop prints the verified result once, then remains open
            # for seven seconds. Leave one second for rendering to settle.
            if phase == "active" and exc.output and b"\n" in exc.output:
                phase, wait = "start", 1.0
                continue
        samples.append(sample(child.pid, phase))
        if phase == "start":
            phase, wait = "end", 5.0
        elif phase == "end":
            phase, wait = "closing", PERIOD_MS / 1000


def summarize(samples, events, pid):
    def marker(phase):
        event, = (r for r in events if r["phase"] == phase)
        return event

    # Align the observer's Linux monotonic clock with the desktop trace.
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
    # The largest RSS and PSS may occur in different snapshots. Retain
    # contemporaneous pairs so shared-page duplication can be investigated.
    rss = max(samples, key=lambda s: s.rss)
    pss = max(samples, key=lambda s: s.pss)
    return {
        "peak_rss_kib": rss.rss, "peak_pss_kib": pss.pss,
        "processes_at_peak_rss": len(rss.ticks), "pss_at_peak_rss_kib": rss.pss,
        "processes_at_peak_pss": len(pss.ticks), "rss_at_peak_pss_kib": pss.rss,
        "loaded_pss_kib": start.pss, "closed_pss_kib": released[0].pss,
        "idle_processes": len(start.ticks), "idle_ticks": sum(end.ticks.values()) - sum(start.ticks.values()),
        "idle_ns": end.end - start.end, "samples": len(samples), "active_samples": len(active),
        "collection_ns": sum(s.end - s.start for s in samples),
    }


def rss_groups(rows):
    groups = {}
    for row in rows:
        data = row["resources"]
        groups.setdefault(data["processes_at_peak_rss"], []).append(data)
    return [{"processes": count, "runs": len(group),
             "rss_kib": statistics.median(r["peak_rss_kib"] for r in group),
             "pss_kib": statistics.median(r["pss_at_peak_rss_kib"] for r in group)}
            for count, group in sorted(groups.items())]
