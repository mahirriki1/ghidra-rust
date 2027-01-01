"""Exercise desktop trace attribution, evidence checks and the offline CLI."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("benchmark-desktop.py")
spec = importlib.util.spec_from_file_location("desktop", SCRIPT)
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
resources = desktop.resources


def report():
    doc = {
        "document_type": "linux_desktop_baseline", "schema_version": 1, "repeats": 3,
        "platform": "x86_64", "kernel": "6.18", "cpu_model": "CPU", "logical_cpus_available": 4,
        "gcc": "gcc 14", "rustc": "rustc 1.98.1", "engine_fingerprint": "engine",
        "worktree_dirty": False, "git_commit": "1" * 40, "executable_sha256": "a" * 64,
        "harness_sha256": "b" * 64, "build_flags_sha256": "c" * 64,
        "display": {"renderer": "renderer", "version": "GL", "width": 1440, "height": 920, "scale": 1},
        "inputs": {}, "runs": [],
    }
    for index, case in enumerate(("sample", "expanded")):
        doc["inputs"][case] = {
            "input_sha256": str(index) * 64, "input_bytes": 20000 + index * 2100000,
            "branch": 1234, "marker": 5678,
        }
    for repeat in range(1, 4):
        for name in ("sample", "expanded"):
            doc["runs"].append({
                "fixture": name, "repeat": repeat,
                "startup_ms": 150, "listing_ms": 350, "first_code_ms": 410, "text_ms": 30,
                "memory_ms": 45, "save_ms": 55, "reopen_ms": 300, "project_bytes": 3200000,
                "initial_open_ms": 100, "reopen_open_ms": 210, "analysis_ms": 130,
                "cached_ms": 14, "cached_adoption_ms": 0.007,
                "reopen_before_open_ms": 60, "reopen_after_open_ms": 30,
                "frames_us": [[15000, 3000] for _ in range(60)], "analysis_frames": 9,
                "evidence": {
                    "functions": 16 if name == "sample" else 1040,
                    "analysis_sha256": "f" * 64, "main_sha256": "d" * 64, "analysis_partial": True,
                    "selected": 1238, "function": 1234, "memory_hits": [[5679, 6], [5686, 6]],
                    "memory_bytes": 2200000 if name == "expanded" else 3000, "name_bytes": 1000,
                },
            })
    return doc


def records():
    rows = []

    def emit(phase, value=1, elapsed=0):
        rows.append({"phase": phase, "pid": 17, "request": 1, "start_us": 1000 * len(rows),
                     "elapsed_us": elapsed, "value": value, "panicking": False, "dropped": 0})

    emit("trace_started")
    emit("desktop_first", 1_200_000_000)
    emit("worker_start")
    emit("open")
    emit("gui_reply_adoption", elapsed=500)
    emit("desktop_listing")
    emit("desktop_code")
    emit("desktop_cached_begin", 1234)
    emit("function_result_lookup", 2)
    emit("function_result_lookup_adoption", elapsed=7)
    emit("desktop_cached_end", 1234)
    emit("desktop_active", 90)
    emit("desktop_analyzing", 0)
    for frame in range(1, 61):
        if frame == 1:
            emit("strings")
            emit("discovery_action_begin")
        if frame == 8:
            emit("discovery_action_adopted")
        emit("gui_frame_cpu", elapsed=230)
        emit("gui_frame_cpu", elapsed=350)
        emit("desktop_active", frame + 90)
        if frame < 8:
            emit("desktop_analyzing", frame)
    emit("desktop_text_begin")
    emit("desktop_text_end")
    emit("desktop_memory_begin")
    emit("desktop_memory_end", 2)
    emit("desktop_save_begin")
    emit("desktop_save_end")
    emit("desktop_project_bytes", 102400)
    emit("desktop_reopen_begin")
    emit("worker_start")
    emit("open")
    emit("gui_reply_adoption", elapsed=300)
    emit("desktop_reopen_end")
    emit("desktop_verified")
    for launch in [r for r in rows if r["phase"] == "worker_start"]:
        rows.insert(rows.index(launch), dict(launch, phase="worker_spawn"))
    for request in [r for r in rows if r["phase"] == "open"]:
        rows.insert(rows.index(request) + 1, dict(request, phase="reply_reader_validation", peer=1,
                                                 start_us=request["start_us"] + 550, elapsed_us=50))
    emit("trace_health", len(rows))
    return rows


class DesktopTraceTests(unittest.TestCase):
    def measure(self, rows):
        return desktop.measure_trace(rows, 17, 1_000_000_000, 2_000_000_000)

    def test_clock_anchor_multiple_passes_and_analysis_overlap(self):
        row = self.measure(records())
        self.assertEqual((row["startup_ms"], row["listing_ms"], row["first_code_ms"]), (200, 204, 205))
        self.assertEqual(row["analysis_frames"], 8)
        self.assertEqual((row["cached_ms"], row["cached_adoption_ms"]), (3, 0.007))
        self.assertEqual(row["cached_through_adoption_ms"], 2.007)
        self.assertEqual(row["frames_us"], [[6000, 580]] + [[4000, 580]] * 6
                         + [[5000, 580]] + [[3000, 580]] * 52)
        self.assertEqual(row["analysis_ms"], 32)
        self.assertEqual(row["reopen_ms"], 4)
        self.assertEqual(row["initial_open_ms"], 1.5)
        self.assertEqual(row["initial_to_reader_ms"], 0.6)
        self.assertEqual(row["initial_adoption_wait_ms"], 0.4)
        self.assertEqual(row["initial_adoption_ms"], 0.5)
        self.assertEqual(row["reopen_open_ms"], 1.3)
        self.assertEqual(row["reopen_before_open_ms"], 2)
        self.assertEqual(row["reopen_after_open_ms"], 0.7)
        self.assertEqual(row["project_bytes"], 102400)

    def test_missing_duplicate_disordered_or_unhealthy_trace_fails(self):
        for phase, key, bad in [
            ("desktop_first", "value", 99), ("desktop_code", "start_us", 1),
            ("desktop_active", "value", 199), ("desktop_analyzing", "value", 3),
            ("desktop_cached_end", "value", 5555), ("function_result_lookup", "value", 1),
            ("function_result_lookup_adoption", "elapsed_us", 9999),
            ("discovery_action_adopted", "phase", "discovery_action_interrupted"),
            ("discovery_action_adopted", "value", 2),
            ("desktop_save_end", "phase", "desktop_save_begin"), ("desktop_verified", "phase", "other"),
            ("desktop_memory_end", "value", 1), ("desktop_text_end", "value", 0),
            ("worker_start", "phase", "other"), ("worker_spawn", "value", 8),
            ("worker_spawn", "elapsed_us", 100), ("open", "request", 2),
            ("reply_reader_validation", "peer", 999), ("reply_reader_validation", "elapsed_us", 550),
            ("reply_reader_validation", "phase", "other"),
            ("gui_reply_adoption", "elapsed_us", 3000),
            ("gui_frame_cpu", "pid", 18), ("desktop_save_end", "panicking", True),
            ("trace_health", "value", 0), ("trace_health", "dropped", 1),
        ]:
            rows = records()
            next(r for r in rows if r["phase"] == phase)[key] = bad
            with self.subTest(phase=phase, key=key), self.assertRaises(ValueError):
                self.measure(rows)
        with self.assertRaises(ValueError):
            self.measure(records()[:-1])

    def test_reopen_requires_one_new_open_and_no_recomputation(self):
        for phase in ("graph", "decompile", "prepare_decompile", "open"):
            rows = records()
            index = next(i for i, r in enumerate(rows) if r["phase"] == "desktop_reopen_end")
            rows.insert(index, dict(rows[index - 1], phase=phase))
            rows[-1]["value"] += 1
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                self.measure(rows)

    def test_setup_must_finish_before_open_and_names_the_correct_worker(self):
        rows = records()
        launches = [r for r in rows if r["phase"] == "worker_start"]
        launches[0].update(elapsed_us=250, value=12)
        launches[1].update(elapsed_us=850, value=15)
        spawns = [r for r in rows if r["phase"] == "worker_spawn"]
        spawns[0].update(elapsed_us=180, value=12)
        spawns[1].update(elapsed_us=540, value=15)
        for event, launch in zip((r for r in rows if r["phase"] == "reply_reader_validation"), launches):
            event.update(peer=launch["value"])
        result = self.measure(rows)
        self.assertEqual((result["initial_spawn_ms"], result["reopen_spawn_ms"]), (0.18, 0.54))
        self.assertEqual((result["initial_worker_ms"], result["initial_worker_pid"]), (0.25, 12))
        self.assertEqual((result["reopen_worker_ms"], result["reopen_worker_pid"]), (0.85, 15))
        launches[1].update(elapsed_us=1001)
        with self.assertRaisesRegex(ValueError, "Open timing"):
            self.measure(rows)

    def test_pre_window_marker_must_enclose_adoption_of_the_first_reply(self):
        rows = records()
        i = next(i for i, r in enumerate(rows) if r["phase"] == "gui_reply_adoption")
        self.assertFalse(self.measure(rows)["initial_pre_window"])
        marker = dict(rows[i], phase="launch_open_adoption")
        rows.insert(i + 1, marker)
        rows[-1]["value"] += 1
        self.assertTrue(self.measure(rows)["initial_pre_window"])
        marker["start_us"] += 1
        with self.assertRaisesRegex(ValueError, "pre-window"):
            self.measure(rows)

    def test_killed_worker_must_have_published_a_clean_open_for_its_own_image(self):
        def event(phase, value=0):
            return dict(phase=phase, pid=123, request=1, value=value,
                        elapsed_us=300 if phase == "open" else 20, dropped=0, panicking=False)

        rows = [event("trace_started"), event("open_read", 80), event("open_snapshot_copy", 80),
                event("open_loader_bytes", 80), event("open_builder_bytes", 0),
                event("open_engine_image"), event("open"), event("request_result_error"),
                event("request_published", 1), event("graph")]
        rows[-1].update(request=2, dropped=3)
        self.assertEqual(desktop.worker_open(rows, 123, 80)["duplicate_bytes"], 80)
        self.assertEqual(desktop.worker_open(rows, 123, 80)["staged_bytes"], 80)
        def staged(*events):
            return desktop.worker_open(rows[:3] + list(events) + rows[3:], 123, 80)
        compact = event("open_snapshot_staged_bytes", 5)
        retained = event("open_snapshot_retained_bytes", 5)
        expanded = event("snapshot_expand", 80)
        self.assertEqual(staged(compact, retained)["duplicate_bytes"], 5)
        self.assertEqual(staged(compact, expanded, retained)["copy_ms"], 0.04)
        for bad in [(expanded,), (compact,), (compact, expanded, expanded, retained),
                    (dict(compact, value=81), retained), (compact, dict(expanded, value=79), retained),
                    (compact, dict(retained, value=80))]:
            with self.assertRaises(ValueError):
                staged(*bad)
        rows[4].update(value=80)
        self.assertEqual(desktop.worker_open(rows, 123, 80)["duplicate_bytes"], 160)
        for i, bad in [(1, {"pid": 456}), (2, {"dropped": 1}), (3, {"value": 12}),
                       (4, {"panicking": True}), (7, {"value": 1}), (8, {"request": 2})]:
            with self.subTest(i=i), self.assertRaises(ValueError):
                desktop.worker_open(rows[:i] + [dict(rows[i], **bad)] + rows[i+1:], 123, 80)

    def test_cache_hit_must_not_send_new_graph_or_decompilation_requests(self):
        for phase in ("graph", "decompile", "prepare_decompile"):
            rows = records()
            index = next(i for i, r in enumerate(rows) if r["phase"] == "desktop_cached_end")
            rows.insert(index, dict(rows[index - 1], phase=phase))
            rows[-1]["value"] += 1
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                self.measure(rows)

    def test_nearest_rank_frame_tail_and_invalid_samples(self):
        samples = [[10000, 1000]] * 56 + [[30000, 2000]] * 4
        self.assertEqual(desktop.frame_metrics(samples),
                         {"frame_ui_p95_ms": 2, "frame_interval_p95_ms": 30,
                          "frame_ui_max_ms": 2, "frame_interval_max_ms": 30})
        for bad in (samples[:-1], samples + [[4, 1]], [[5, 6]] * 60, [[True, 1]] * 60, [[0, 0]] * 60):
            with self.assertRaises(ValueError):
                desktop.frame_metrics(bad)


class DesktopResourceTests(unittest.TestCase):
    def test_process_names_and_reaped_child_cpu(self):
        # The last ')' ends comm even with whitespace or non-UTF-8 bytes.
        fields = [b"S", b"17"] + [b"0"] * 9 + [b"10", b"3", b"8", b"1"] + [b"0"] * 4 + [b"400"]
        with patch.object(Path, "read_bytes", return_value=b"23 (x) \xff (y)) " + b" ".join(fields)):
            self.assertEqual(resources.stat(23), (17, 400, 22))
        with patch.object(Path, "read_bytes", return_value=b"23 (gone) Z 1"):
            self.assertIsNone(resources.stat(23))

    @unittest.skipUnless(sys.platform in ("linux", "win32"), "native observer")
    def test_samples_include_live_descendants_and_stop_at_root(self):
        script = ("import subprocess, sys\n"
                  "with subprocess.Popen([sys.executable, '-I', '-B', '-c', 'input()'],"
                  " stdin=subprocess.PIPE) as p:\n"
                  " print(p.pid, flush=True)\n"
                  " sys.stdin.readline()\n"
                  " p.communicate(b'\\n', timeout=5)")
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", script], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as child:
            try:
                descendant = int(child.stdout.readline())
                data = resources.native_sample(child.pid, "active")
                self.assertEqual({pid for pid, birth in data.ticks}, {child.pid, descendant})
                if sys.platform == "win32":
                    self.assertGreater(data.working_set, 0)
                    self.assertGreater(data.private, 0)
                    self.assertTrue(0 < data.root_private < data.private)
                    self.assertTrue(0 < data.root_working_set < data.working_set)
                else:
                    self.assertGreater(data.pss, 0)
                    self.assertGreaterEqual(data.rss, data.pss)
            finally:
                child.communicate(b"\n", timeout=10)
        self.assertEqual(child.returncode, 0)
        resources.check_exit([data], child.pid)

    def test_windows_commit_is_independent_of_resident_memory_and_cannot_be_read_as_pss(self):
        samples = dict(peak_working_set_kib=100, peak_private_kib=150, loaded_private_kib=135,
                       closed_private_kib=60, processes_at_peak_working_set=2,
                       processes_at_peak_private=3, working_set_at_peak_private_kib=90,
                       private_at_peak_working_set_kib=140, samples=10, active_samples=3,
                       idle_processes=2, idle_ticks=1_000_000, idle_ns=5_000_000_000, collection_ns=20)
        sampler = dict(tree="toolhelp", ticks_per_second=10**7, peak_details=True)
        result = desktop.resource_metrics(samples, sampler)
        self.assertEqual(result["idle_cpu_percent"], 2)
        self.assertEqual(result["peak_private_kib"], 150)
        with self.assertRaises(ValueError):
            desktop.resource_metrics(samples, dict(sampler, tree="proc"))
        with self.assertRaises(ValueError):
            desktop.resource_metrics(dict(samples, working_set_at_peak_private_kib=101), sampler)

        from types import SimpleNamespace
        loaded = SimpleNamespace(working_set=100, private=135, root_working_set=60, root_private=75)
        saving = SimpleNamespace(working_set=90, private=150, root_working_set=55, root_private=99)
        samples.update(resources.windows_breakdown([loaded, saving], loaded))
        samples.update(private_at_peak_working_set_kib=135)
        sampler.update(process_split=True)
        desktop.resource_metrics(samples, sampler)
        self.assertEqual(samples["children_private_at_peak_private_kib"], 51)
        self.assertEqual(samples["children_private_at_peak_working_set_kib"], 60)
        with self.assertRaisesRegex(ValueError, "process split"):
            desktop.resource_metrics(dict(samples, desktop_private_at_peak_private_kib=75), sampler)

    def test_active_cpu_skips_short_windows_and_reused_pids(self):
        events = [{"phase": "worker_start", "start_us": 10, "value": 21},
                  {"phase": "desktop_active", "start_us": 100_000},
                  {"phase": "desktop_active", "start_us": 400_000},
                  {"phase": "worker_start", "start_us": 500_000, "value": 25}]

        def sample(ms, a, b, worker=(21, 12)):
            return resources.Sample("active", ms * 10**6, (ms + 10) * 10**6,
                                    {(17, 10): a, worker: b}, 12000, 2000)

        # Neither sample crossing an edge may contribute to the rate.
        rows = [sample(1095, 0, 0), sample(1120, 20, 40), sample(1180, 22, 43),
                sample(1240, 27, 49), sample(1395, 120, 200)]
        self.assertEqual(resources.frame_cpu(rows, events, 10**9, 17),
                         {"ticks": 16, "duration_ns": 120_000_000, "samples": 3, "processes": 2})
        self.assertIsNone(resources.frame_cpu(rows[2:], events, 10**9, 17))
        self.assertIsNone(resources.frame_cpu(rows, events, 10**9, 99))
        for middle in (sample(1180, 21, 42, (21, 13)), sample(1180, 21, 39)):
            rows[2] = middle
            self.assertIsNone(resources.frame_cpu(rows, events, 10**9, 17))

    def test_idle_must_be_between_verification_and_close_with_same_worker(self):
        # The first event's wall-clock anchor is 1 s after trace origin.
        events = [{"phase": "desktop_first", "value": 2 * 10**9, "start_us": 10**6},
                  {"phase": "desktop_verified", "start_us": 2 * 10**6},
                  {"phase": "resource_idle_end", "start_us": 9 * 10**6},
                  {"phase": "resource_closed", "start_us": 9_100_000}]

        def snap(phase, ms, ticks):
            return resources.Sample(phase, ms * 10**6, (ms + 5) * 10**6, ticks, 13000, 2000 * len(ticks))

        opened = {(17, 10): 230, (21, 12): 120}
        samples = [snap("active", 2200, opened), snap("active", 2400, opened),
                   snap("start", 4010, opened), snap("end", 9020, {(17, 10): 231, (21, 12): 122}),
                   snap("closing", 10680, {(17, 10): 239})]
        samples[0] = samples[0]._replace(ticks={**opened, (30, 13): 1}, rss=18000, pss=3500)
        data = resources.summarize(samples, events, 17)
        self.assertEqual((data["idle_ticks"], data["idle_ns"]), (3, 5_010_000_000))
        self.assertEqual((data["loaded_pss_kib"], data["closed_pss_kib"]), (4000, 2000))
        self.assertEqual((data["processes_at_peak_rss"], data["peak_rss_kib"], data["pss_at_peak_rss_kib"]),
                         (3, 18000, 3500))
        self.assertEqual((data["processes_at_peak_pss"], data["peak_pss_kib"], data["rss_at_peak_pss_kib"]),
                         (2, 4000, 13000))
        self.assertAlmostEqual(desktop.resource_metrics(data, {"ticks_per_second": 100})["idle_cpu_percent"],
                               3 / 5.01)
        self.assertIsNone(data["frame_cpu"])
        window = {"ticks": 16, "duration_ns": 120_000_000, "samples": 3, "processes": 2}
        augmented = dict(data, frame_cpu=window, samples=6, active_samples=3)
        rate = desktop.resource_metrics(augmented, {"ticks_per_second": 100})["frame_cpu_percent"]
        self.assertAlmostEqual(rate, 100 * 16 / 12)
        with self.assertRaises(ValueError):
            desktop.resource_metrics(dict(data, frame_cpu=window), {"ticks_per_second": 100})
        for index, change in [
                (2, snap("start", 3200, opened)), (3, snap("end", 10200, opened)),
                (3, snap("end", 9010, opened)), (3, snap("end", 9020, {(17, 10): 236, (21, 99): 123})),
                (3, snap("end", 9020, {(17, 10): 229, (21, 12): 122})),
                (4, snap("closing", 10680, opened)), (4, snap("closing", 10300, {(17, 10): 239}))]:
            modified = samples.copy()
            modified[index] = change
            with self.subTest(index=index, change=change), self.assertRaises(ValueError):
                resources.summarize(modified, events, 17)


@unittest.skipUnless(os.environ.get("GHIDRA_RUST_TEST_PERF_FIXTURES") == "1",
                     "opt in to native builds of the generated benchmark fixtures")
class NativeFixtureTests(unittest.TestCase):
    def test_rebuilt_images_and_symbols_match_across_temporary_directories(self):
        def build_all():
            inputs = {}
            for case in desktop.SCALE_CASES:
                for standalone in ([True] if desktop.WINDOWS else [False, True]):
                    with tempfile.TemporaryDirectory() as folder:
                        binary, symbols = desktop.fixtures.build(Path(folder), case, freestanding=standalone)
                        entries = tuple(symbols[k] for k in ("main", "branch_loop", "search_wildcard_marker"))
                        self.assertEqual(len(set(entries)), 3)
                        self.assertGreater(min(entries), 0)
                        self.assertGreater(binary.stat().st_size, desktop.fixtures.PAYLOAD[case])
                        inputs[case, standalone] = desktop.digest(binary), entries
            return inputs

        before = build_all()
        # A seconds-resolution linker timestamp can hide changes in rapid builds.
        time.sleep(1.1)
        self.assertEqual(before, build_all())


class StagedBuildTests(unittest.TestCase):
    def test_archived_revision_cannot_reuse_a_different_builds_library(self):
        app = dict(target=dict(name="ghidra-rust"), fresh=False, executable="fixture",
                   features=["performance", "capture"], profile=dict(debug_assertions=False))
        lib = dict(target=dict(name="ghidra_rust"), fresh=True)
        for target in [lib, app]:
            with self.subTest(target=target["target"]["name"]):
                lib["fresh"] = app["fresh"] = False
                target["fresh"] = True
                output = "\n".join(map(json.dumps, [lib, app]))
                with patch.object(desktop, "command", return_value=output):
                    with self.assertRaisesRegex(ValueError, "reused"):
                        desktop.build(Path("archive"))

    def test_archived_release_probes_cannot_reuse_stale_builds_or_test_hook_features(self):
        for client, target in [(True, "worker-profile"), (False, "ghidra_rust")]:
            executable = dict(executable=target, target=dict(name=target), fresh=False,
                              profile=dict(test=not client, debug_assertions=False), features=["capture", "performance"])
            with patch.object(desktop, "command", return_value=json.dumps(executable)):
                self.assertEqual(desktop.build_probe(Path("archive"), client=client), Path(target))
            for change in [dict(fresh=True), dict(features=["capture", "performance", "test-hooks"]),
                           dict(profile=dict(test=client, debug_assertions=False))]:
                with self.subTest(client=client, change=change), patch.object(
                        desktop, "command", return_value=json.dumps({**executable, **change})):
                    with self.assertRaisesRegex(ValueError, "fresh release"):
                        desktop.build_probe(Path("archive"), client=client)

    def test_archive_overlay_is_explicit_and_never_targets_the_working_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            path = archive / desktop.PROBES
            path.parent.mkdir(parents=True)
            path.write_bytes(b"older test")
            original = desktop.digest(path)
            working = desktop.digest(desktop.ROOT / desktop.PROBES)
            with self.assertRaisesRegex(ValueError, "different hot path"):
                desktop.archive_probes(archive, False)
            self.assertEqual(desktop.digest(path), original)
            with self.assertRaisesRegex(ValueError, "private archived"):
                desktop.archive_probes(desktop.ROOT, True)
            with self.assertRaisesRegex(ValueError, "requires --revision"):
                desktop.stage(archive / "result", hot_paths=True, overlay=True)
            self.assertEqual(desktop.archive_probes(archive, True), (original, working))
            self.assertEqual(desktop.digest(path), working)
            self.assertEqual(desktop.digest(desktop.ROOT / desktop.PROBES), working)

    def test_staging_copies_a_verified_build_and_detects_substitutions(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            executable = folder / ("ghidra-rust.exe" if desktop.WINDOWS else "ghidra-rust")
            executable.write_bytes(b"trusted local executable placeholder")
            meta = dict(git_commit="a" * 40, worktree_dirty=False, rustc="rustc 1.98.1",
                        executable_sha256=desktop.digest(executable), build_flags_sha256="b" * 64,
                        harness_sha256=desktop.protocol_hash())
            staged = folder / "before"
            with patch.object(desktop, "build_info", return_value=(executable, meta)) as build:
                desktop.stage(staged)
                with self.assertRaisesRegex(ValueError, "new staging directory"):
                    desktop.stage(staged)
                build.assert_called_once()
            executable.write_bytes(b"a later build")
            saved, provenance = desktop.staged(staged)
            self.assertEqual(provenance, meta)
            self.assertNotEqual(executable.read_bytes(), saved.read_bytes())
            with patch.object(desktop, "protocol_hash", return_value="c" * 64):
                with self.assertRaisesRegex(ValueError, "protocol differs"):
                    desktop.staged(staged)
            saved.write_bytes(b"unverified replacement")
            with self.assertRaisesRegex(ValueError, "executable changed"):
                desktop.staged(staged)


class DesktopComparisonTests(unittest.TestCase):
    def setUp(self):
        self.base = report()
        self.new = copy.deepcopy(self.base)
        self.new.update(git_commit="2" * 40, executable_sha256="e" * 64)

    def compare(self, expected, output="json", raw=None):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / f"report{i}.json" for i in range(2)]
            contents = [json.dumps(self.base).encode(), raw if raw is not None else json.dumps(self.new).encode()]
            for path, data in zip(paths, contents):
                path.write_bytes(data)
            run = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "--compare", *paths, "--format", output],
                                 capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(run.returncode, expected, run.stderr or run.stdout)
            self.assertNotIn("Traceback", run.stderr)
            for path, data in zip(paths, contents):
                self.assertEqual(path.read_bytes(), data)
            if expected == 2:
                self.assertFalse(run.stdout)
                self.assertIn("Cannot benchmark", run.stderr)
                return run.stderr
            self.assertFalse(run.stderr)
            return json.loads(run.stdout) if output == "json" else run.stdout

    def test_stable_slow_baseline_passes_but_misses_target(self):
        case = self.compare(0)["fixtures"]["sample"]
        self.assertTrue(case["analysis_partial"])
        self.assertFalse(case["metrics"]["listing_ms"]["meets_target"])
        self.assertTrue(case["metrics"]["startup_ms"]["meets_target"])
        self.assertEqual(case["analysis_frames"], 27)
        self.assertIn("above target", self.compare(0, "table"))

    def test_native_worker_timing_and_payloads_require_the_matching_input(self):
        self.base.update(document_type="windows_desktop_baseline", schema_version=2,
                         graphics_sha256="5" * 64, compiler="MSVC")
        for identity in self.base["inputs"].values():
            identity["main"] = 1230
        for row in self.base["runs"]:
            size = self.base["inputs"][row["fixture"]]["input_bytes"]
            row.update(host_busy_percent=12.5, cached_main=1230, cached_through_adoption_ms=0.010)
            for phase in ("initial", "reopen"):
                row[phase + "_worker_ms"] = 4
                row[phase + "_spawn_ms"] = 3
                row[phase + "_worker_pid"] = 100
                row[phase + "_worker_open"] = dict(scan_bytes=size, loader_bytes=size, builder_bytes=0,
                                                   duplicate_bytes=size, engine_ms=15, copy_ms=2, open_ms=20)
        self.new = copy.deepcopy(self.base)
        for row in self.new["runs"][::2]:
            row["initial_worker_ms"] = 12
        self.assertTrue(self.compare(1)["fixtures"]["sample"]["metrics"]["initial_worker_ms"]["regression"])
        self.new["runs"][0]["reopen_worker_open"]["duplicate_bytes"] = 0
        self.assertIn("worker Open evidence", self.compare(2))
        self.new = copy.deepcopy(self.base)
        self.new["runs"][0]["cached_main"] += 1
        self.assertIn("cached destination", self.compare(2))
        self.new = copy.deepcopy(self.base)
        size = self.base["inputs"]["sample"]["input_bytes"]
        self.new["runs"][0]["reopen_worker_open"].update(builder_bytes=size, duplicate_bytes=2 * size)
        self.assertIn("unstable worker image ownership", self.compare(2))

    def test_target_counts_are_strict_and_independent_of_median(self):
        self.new["runs"][0]["cached_ms"] = 16
        case = self.compare(0)["fixtures"]["sample"]
        metric = case["metrics"]["cached_ms"]
        self.assertTrue(metric["meets_target"])
        self.assertEqual((metric["baseline_target_hits"], metric["target_hits"]), (3, 2))
        self.assertIn("under target 3/3 -> 2/3", self.compare(0, "table"))
        recorded = desktop.summary(self.new)["fixtures"]["sample"]["metrics"]["cached_ms"]
        self.assertNotIn("baseline_target_hits", recorded)
        self.assertEqual(recorded["target_hits"], 2)

    def test_stalls_once_per_run_escape_p95_but_fail_independent_maxima(self):
        for row in self.new["runs"][::2]:
            # UI work spikes in a different interval from the longest gap.
            row["frames_us"][8] = [110000, 2000]
            row["frames_us"][9] = [15000, 13000]
            row.update(frame_interval_max_ms=1, frame_ui_max_ms=1)
        case = self.compare(1)["fixtures"]["sample"]
        self.assertEqual({k for k, m in case["metrics"].items() if m["regression"]},
                         {"frame_interval_max_ms", "frame_ui_max_ms"})
        self.assertEqual(case["analysis_over_budget"], 3)
        self.assertEqual(case["slowest_interval"], {
            "repeat": 1, "interval": 9, "interval_ms": 110, "ui_ms": 2, "during_analysis": True})

    def test_isolated_stall_is_located_but_does_not_fail_the_suite(self):
        self.new["runs"][4]["frames_us"][9] = [190000, 24000]
        case = self.compare(0)["fixtures"]["sample"]
        self.assertEqual(case["metrics"]["frame_interval_max_ms"]["candidate"], 15)
        self.assertEqual((case["analysis_over_budget"], case["over_budget"]), (0, 1))
        self.assertEqual(case["slowest_interval"], {
            "repeat": 3, "interval": 10, "interval_ms": 190, "ui_ms": 24, "during_analysis": False})
        self.assertIn("round 3, interval 10, started after analysis", self.compare(0, "table"))

    def test_faster_listing_alone_does_not_fail_the_code_gap_check(self):
        for row in self.new["runs"][::2]:
            row["listing_ms"] -= 100
        gap = self.compare(0)["fixtures"]["sample"]["metrics"]["listing_to_code_ms"]
        self.assertTrue(gap["gap_only"])
        self.assertFalse(gap["regression"])
        self.assertIn("longer gap only", self.compare(0, "table"))

    def test_longer_wait_for_code_within_overall_launch_allowance(self):
        # Compute the gap within each launch, including same-pass replies.
        for row, listing in zip(self.base["runs"][::2], (350, 340, 390)):
            row.update(listing_ms=listing, first_code_ms=listing)
        for row, listing, code in zip(self.new["runs"][::2], (351, 300, 383), (391, 395, 398)):
            row.update(listing_ms=listing, first_code_ms=code, listing_to_code_ms=0)
        metrics = self.compare(1)["fixtures"]["sample"]["metrics"]
        self.assertEqual({k for k, m in metrics.items() if m["regression"]}, {"listing_to_code_ms"})
        gap = metrics["listing_to_code_ms"]
        self.assertEqual((gap["baseline"], gap["candidate"]), (0, 40))
        self.assertIsNone(gap["change_percent"])

    def add_resources(self, doc):
        doc["sampler"] = {"period_ms": 50, "ticks_per_second": 100}
        for row in doc["runs"]:
            row["resources"] = {"peak_rss_kib": 99000, "peak_pss_kib": 84000, "loaded_pss_kib": 80000,
                                "closed_pss_kib": 40000, "samples": 35, "active_samples": 19,
                                "idle_processes": 3, "idle_ticks": 0, "idle_ns": 5_000_000_000,
                                "collection_ns": 350_000_000}

    def test_resource_mode_isolates_timing_and_gates_cpu_and_memory(self):
        self.add_resources(self.base)
        self.assertIn("incompatible sampler", self.compare(2))
        self.add_resources(self.new)
        for row in self.new["runs"]:
            row["text_ms"] *= 10
        case = self.compare(0)["fixtures"]["sample"]
        self.assertTrue(case["metrics"]["idle_cpu_percent"]["meets_target"])
        self.assertNotIn("text_ms", case["metrics"])
        self.assertNotIn("listing_to_code_ms", case["metrics"])
        self.assertNotIn("frame_interval_max_ms", case["metrics"])
        self.assertNotIn("slowest_interval", case)
        self.assertEqual(case["median_sample_ms"], 10)
        for row in self.new["runs"][::2]:
            row["resources"].update(idle_ticks=6, loaded_pss_kib=110000, closed_pss_kib=50000,
                                    peak_pss_kib=120000, peak_rss_kib=135000)
        case = self.compare(1)["fixtures"]["sample"]
        self.assertTrue(all(m["regression"] for m in case["metrics"].values()))
        self.assertIsNone(case["metrics"]["idle_cpu_percent"]["change_percent"])
        self.assertFalse(case["metrics"]["idle_cpu_percent"]["meets_target"])
        self.assertIn("process-tree sample", self.compare(1, "table"))

    def test_resource_samples_must_be_complete(self):
        self.add_resources(self.base)
        for key, bad in (("peak_pss_kib", 70000), ("idle_ticks", -1), ("idle_ns", 4000000000),
                         ("idle_processes", 1), ("closed_pss_kib", 0), ("active_samples", 0)):
            self.new = copy.deepcopy(self.base)
            self.new["runs"][0]["resources"][key] = bad
            with self.subTest(key=key):
                self.compare(2)
        self.new = copy.deepcopy(self.base)
        self.new["sampler"]["ticks_per_second"] = 250
        self.assertIn("incompatible sampler", self.compare(2))
        self.new["runs"][0].pop("resources")
        self.assertIn("mode mismatch", self.compare(2))

    def test_memory_peak_groups_are_diagnostic_and_keep_contemporaneous_values(self):
        self.add_resources(self.base)
        self.base["sampler"]["peak_details"] = True
        for row in self.base["runs"]:
            row["resources"].update(processes_at_peak_rss=3, pss_at_peak_rss_kib=73000,
                                    processes_at_peak_pss=3, rss_at_peak_pss_kib=97000)
        self.new = copy.deepcopy(self.base)
        self.new["runs"][0]["resources"].update(
            processes_at_peak_rss=4, peak_rss_kib=148000, pss_at_peak_rss_kib=76000)
        result = self.compare(0)["fixtures"]["sample"]
        self.assertEqual(result["baseline_rss_groups"],
                         [{"processes": 3, "runs": 3, "rss_kib": 99000, "pss_kib": 73000}])
        self.assertEqual(result["candidate_rss_groups"], [
            {"processes": 3, "runs": 2, "rss_kib": 99000, "pss_kib": 73000},
            {"processes": 4, "runs": 1, "rss_kib": 148000, "pss_kib": 76000}])
        self.assertIn("processes at peak RSS 4", self.compare(0, "table"))
        for key, bad in (("processes_at_peak_rss", 0), ("pss_at_peak_rss_kib", 91000),
                         ("rss_at_peak_pss_kib", 10000), ("processes_at_peak_pss", 99)):
            self.new = copy.deepcopy(self.base)
            self.new["runs"][0]["resources"][key] = bad
            with self.subTest(key=key):
                self.compare(2)

    def test_sustained_startup_search_project_and_frame_regressions(self):
        for row in self.new["runs"][1::2]:
            row.update(startup_ms=250, listing_ms=600, first_code_ms=700, text_ms=80, memory_ms=75,
                       cached_ms=22,
                       save_ms=150, reopen_ms=400, project_bytes=4000000,
                       initial_open_ms=160, reopen_open_ms=310, analysis_ms=250, analysis_frames=17)
            row["frames_us"][-5:] = [[33000, 8500]] * 5
        result = self.compare(1)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(all(m["regression"] for m in result["fixtures"]["expanded"]["metrics"].values()))
        self.assertFalse(any(m["regression"] for m in result["fixtures"]["sample"]["metrics"].values()))
        self.assertEqual(result["fixtures"]["expanded"]["over_budget"], 15)

    def test_noise_and_output_changes_are_distinct(self):
        for row, duration in zip(self.new["runs"][::2], (110, 125, 15)):
            row["text_ms"] = duration
        self.assertTrue(self.compare(0)["fixtures"]["sample"]["metrics"]["text_ms"]["noisy_increase"])
        self.new["runs"][2]["evidence"]["analysis_sha256"] = "5" * 64
        self.assertEqual(self.compare(1)["fixtures"]["sample"]["output_changes"], [2])
        self.base["runs"][2]["evidence"]["analysis_partial"] = False
        self.assertIn("unstable reference", self.compare(2))

    def test_mismatched_renderer_inputs_and_environment_are_incomparable(self):
        for key, value in (("display", dict(self.base["display"], renderer="other")),
                           ("gcc", "different"), ("harness_sha256", "6" * 64),
                           ("build_flags_sha256", "9" * 64), ("kernel", "different")):
            self.new = report()
            self.new[key] = value
            with self.subTest(key=key):
                self.assertIn("incompatible", self.compare(2))
        self.new = report()
        self.new["inputs"]["sample"]["input_sha256"] = "4" * 64
        self.assertIn("incompatible inputs", self.compare(2))

    def test_incomplete_results_or_shortcuts_cannot_pass(self):
        for key, bad in (("repeat", True), ("fixture", "expanded"), ("frames_us", []),
                         ("startup_ms", -1), ("reopen_ms", 0), ("first_code_ms", 10),
                         ("reopen_open_ms", 600), ("initial_open_ms", 360),
                         ("analysis_frames", 0), ("analysis_frames", 3), ("project_bytes", "50"),
                         ("cached_adoption_ms", 15), ("memory_ms", 100000)):
            self.new = report()
            self.new["runs"][0][key] = bad
            with self.subTest(key=key):
                self.compare(2)
        for key, bad in (("memory_hits", [[5679, 6]]), ("memory_bytes", 1024),
                         ("function", 6000), ("analysis_sha256", "bad")):
            self.new = report()
            self.new["runs"][1]["evidence"][key] = bad
            with self.subTest(key=key):
                self.compare(2)
        self.new = report()
        self.new["runs"].pop()
        self.compare(2)

    def test_corrupt_or_wrong_report_is_rejected(self):
        for bad in [b"{}", b"[]", b'{"k": 1, "k": 2}', b'{"k":NaN}', b"[" * 2000,
                    b" " * (4 * 1024 * 1024 + 1)]:
            self.compare(2, raw=bad)
        self.new["repeats"] = 1
        self.new["runs"] = self.new["runs"][:2]
        self.compare(2)


if __name__ == "__main__":
    unittest.main()
