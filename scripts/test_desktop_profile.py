"""Check the desktop profiler's worker joins and native frame attribution."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("profiler", Path(__file__).with_name("profile-desktop.py"))
profiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profiler)


def scenario():
    rows = []

    def emit(phase, start, elapsed=0, request=0, value=0, peer=0):
        rows.append(dict(phase=phase, start_us=start, elapsed_us=elapsed,
                         request=request, value=value, peer=peer))

    def submission(t, *markers, ui=22, swap=300):
        # Two layout passes. The outer span is published last.
        emit("gui_frame_cpu", t + 40, 8)
        emit("gui_frame_cpu", t + 55, ui)
        for marker in markers:
            emit("desktop_" + marker, t + 100)
        emit("render_tessellate", t + 150, 10)
        emit("render_paint", t + 190, 100)
        emit("render_swap", t + 400, swap)
        emit("render_frame", t, 900)

    def reply(n, start):
        emit("reply_preflight_scan", start, 5, value=n, peer=7)
        emit("reply_parse", start + 10, 15, n, peer=7)
        emit("reply_reader_validation", start + 30, 20, n, peer=7)
        emit("gui_reply_adoption", start + 100, 10, n)

    emit("worker_start", 100, 10, value=7)
    emit("open", 150, request=1)
    submission(100, "first")
    reply(1, 1000)
    emit("graph", 1250, request=2)
    reply(2, 1300)
    submission(2100, "listing", "code")
    submission(3100, "cached_end")
    submission(4100, "active")
    submission(5100, "active", ui=32, swap=400)
    submission(6100, "active")
    emit("desktop_text_begin", 7200)
    # A new worker reuses the Open ID after the measured launch.
    emit("worker_start", 8000, 10, value=9)
    emit("open", 8100, request=1)
    emit("reply_preflight_scan", 9000, 5, value=1, peer=9)
    emit("gui_reply_adoption", 9100, 10, request=1)
    return rows, dict(repeat=1, analysis_frames=1, startup_ms=0.7, listing_ms=2.7, first_code_ms=2.7,
                      cached_ms=1.0, frames_us=[[1000, 40], [1000, 30]])


class DesktopProfileTests(unittest.TestCase):
    def test_staged_profile_binds_the_checked_build_without_recompiling(self):
        with patch.object(profiler.desktop, "staged", return_value=("binary", {"git_commit": "before"})) as read:
            with self.assertRaisesRegex(ValueError, "application-only"):
                profiler.profile_build(False, Path("stage"))
            read.assert_not_called()
            _, meta = profiler.profile_build(True, Path("stage"))
            read.assert_called_once_with(Path("stage"))
            self.assertEqual(meta["git_commit"], "before")

    def test_worker_can_send_open_before_the_first_pass_and_reuse_ids_on_reopen(self):
        rows, measured = scenario()
        result = profiler.profile(rows, measured)
        self.assertEqual(result["open_during_first_render_us"], 600)
        self.assertFalse(result["open_adopted_before_draw"])
        self.assertEqual(result["first_ui_us"], 60)
        self.assertEqual(result["open_queued_before_first_us"], 0)
        parts = result["listing_parts_us"]
        self.assertEqual(parts, {
            "before_worker": 600, "worker_start": 10, "open_dispatch": 40,
            "open_round_trip": 850, "open_reader": 50, "open_wait": 50, "open_adopt": 10,
            "graph_dispatch": 140, "graph_round_trip": 50, "graph_reader": 50, "graph_wait": 50,
            "graph_adopt": 10, "after_graph": 790,
        })
        self.assertEqual(sum(parts.values()), 2700)
        next(r for r in rows if r["phase"] == "open")["start_us"] = 950
        self.assertEqual(profiler.profile(rows, measured)["open_during_first_render_us"], 0)

    def test_worker_reply_can_be_ready_before_the_window_exists(self):
        rows, measured = scenario()
        # Shift only the first submitted frame. Open finishes on the reader
        # at 1050, gets adopted at 1100, and the UI pass completes at 1150.
        for row in rows[2:]:
            row["start_us"] += 950
            if row["phase"] == "render_frame":
                break
        result = profiler.profile(rows, measured)
        self.assertEqual(result["open_queued_before_first_us"], 50)
        self.assertEqual(result["open_during_first_render_us"], 0)
        self.assertEqual(sum(result["listing_parts_us"].values()), 2700)

    def test_interval_includes_previous_swap_and_next_pair_of_passes(self):
        rows, measured = scenario()
        result = profiler.profile(rows, measured)
        self.assertEqual(result["frame_parts_us"], [[10, 100, 300, 100, 40, 450],
                                                     [10, 100, 400, 100, 30, 360]])
        self.assertEqual(result["to_swap_return_us"]["listing"], 600)
        summary = profiler.summarize([{**measured, **result}])
        self.assertAlmostEqual(summary["milestones"]["cached_end"]["swap_return_ms"], 1.6)
        self.assertEqual(summary["frame_parts"]["swap"]["share_percent"], 35)
        self.assertIsNone(summary["frame_parts"]["swap"]["over_budget_share_percent"])
        other = {**measured, **result, "repeat": 2, "frames_us": [[1000, 40], [20000, 30]],
                 "frame_parts_us": [result["frame_parts_us"][0], [10, 100, 19400, 100, 30, 360]]}
        summary = profiler.summarize([{**measured, **result}, other])
        self.assertEqual(summary["over_budget"], 1)
        active = summary["during_analysis"]
        self.assertEqual((active["frames"], active["over_budget"]), (2, 0))
        self.assertEqual(active["interval_p95_ms"], 1)
        self.assertAlmostEqual(active["frame_parts"]["swap"]["share_percent"], 30)
        self.assertAlmostEqual(summary["frame_parts"]["swap"]["over_budget_share_percent"], 97)
        slow = summary["slowest_interval"]
        self.assertEqual((slow["repeat"], slow["interval"], slow["during_analysis"]), (2, 2, False))
        self.assertEqual(slow["parts_ms"]["swap"], 19.4)
        self.assertEqual(slow["parts_ms"]["ui"], slow["ui_ms"])
        self.assertAlmostEqual(sum(slow["parts_ms"].values()), slow["interval_ms"])

    def test_adoption_before_drawing_requires_a_complete_first_callback(self):
        rows, measured = scenario()
        for r in rows:
            if r["phase"] in ("desktop_first", "gui_frame_cpu") and r["start_us"] <= 200:
                r["start_us"] += 1100
        result = profiler.profile(rows, measured, application_only=True)
        self.assertTrue(result["open_adopted_before_draw"])
        self.assertEqual(result["open_queued_before_first_us"], 50)
        first = next(r for r in rows if r["phase"] == "gui_frame_cpu")
        first["elapsed_us"] = 200
        with self.assertRaisesRegex(ValueError, "initial UI"):
            profiler.profile(rows, measured, application_only=True)

    def test_early_graph_requires_a_ready_reply_in_the_launch_callback(self):
        rows, measured = scenario()
        self.assertFalse(profiler.profile(rows, measured)["graph_adopted_during_launch"])
        marker = dict(phase="gui_launch_graph_early", start_us=1390, elapsed_us=0, request=0, value=0)
        rows.append(marker)
        with self.assertRaisesRegex(ValueError, "early graph"):
            profiler.profile(rows, measured, application_only=True)
        next(r for r in rows if r["phase"] == "desktop_first")["start_us"] = 1500
        rows.append(dict(phase="gui_frame_cpu", start_us=1230, elapsed_us=240, request=0, value=0))
        self.assertTrue(profiler.profile(rows, measured, application_only=True)["graph_adopted_during_launch"])
        marker["start_us"] = 1301
        with self.assertRaisesRegex(ValueError, "early graph"):
            profiler.profile(rows, measured, application_only=True)

    def test_cached_redraw_needs_the_same_function_and_a_following_callback(self):
        rows, measured = scenario()
        finish = next(r for r in rows if r["phase"] == "desktop_cached_end")
        finish["value"] = 0x1000
        rows.append(dict(phase="desktop_cached_begin", start_us=3050, elapsed_us=0, value=0x1000))
        self.assertFalse(profiler.profile(rows, measured)["cached_redraw"])
        redraw = dict(phase="gui_cached_redraw", start_us=3100, elapsed_us=0, value=0x1000)
        rows.append(redraw)
        self.assertTrue(profiler.profile(rows, measured)["cached_redraw"])
        redraw["value"] = 0x1040
        with self.assertRaisesRegex(ValueError, "address changed"):
            profiler.profile(rows, measured)
        redraw.update(value=0x1000, start_us=3190)
        with self.assertRaisesRegex(ValueError, "lacks a new UI pass"):
            profiler.profile(rows, measured)

    def test_early_dispatch_requires_an_installation_during_analysis(self):
        rows, measured = scenario()
        rows.append(dict(phase="gui_discovery_early_dispatch", start_us=5185, elapsed_us=0))
        with self.assertRaises(ValueError):
            profiler.profile(rows, measured)
        rows.append(dict(phase="gui_discovery_install_filter", start_us=5160, elapsed_us=20))
        rows.append(dict(phase="gui_discovery_install_filter", start_us=7300, elapsed_us=20))
        result = profiler.profile(rows, measured)
        self.assertEqual((result["early_dispatches"], result["discovery_install_attempts"]), (1, 1))
        self.assertEqual(result["early_discovery_batches"], 0)
        rows.append(dict(phase="gui_discovery_early_batch", start_us=5186, elapsed_us=0))
        result = profiler.profile(rows, measured)
        self.assertEqual(result["early_discovery_batches"], 1)
        rows.append(dict(phase="gui_discovery_early_batch", start_us=5187, elapsed_us=0))
        with self.assertRaises(ValueError):
            profiler.profile(rows, measured)

    def test_discovery_traffic_separates_progress_from_the_terminal_result(self):
        rows, measured = scenario()
        rows.append(dict(phase="discover", start_us=4220, elapsed_us=0, request=3))
        replies = [dict(phase="reply_reader_validation", start_us=t, elapsed_us=1, request=3, peer=7)
                   for t in (4260, 4280, 4290, 4300)]
        rows.extend(replies)
        terminal = dict(phase="gui_reply_adoption", start_us=5142, elapsed_us=1, request=3)
        rows.append(terminal)
        result = profiler.profile(rows, measured, application_only=True)
        self.assertEqual(result["discovery_progress_per_request"], [3])
        replies[0]["peer"] = 9
        with self.assertRaisesRegex(ValueError, "different worker"):
            profiler.profile(rows, measured)
        replies[0]["peer"] = 7
        terminal["start_us"] = 4270
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            profiler.profile(rows, measured)
        rows.pop()
        with self.assertRaisesRegex(ValueError, "gui_reply_adoption"):
            profiler.profile(rows, measured)

    def test_application_profile_keeps_unobserved_render_work_separate(self):
        rows, measured = scenario()
        rows = [r for r in rows if not r["phase"].startswith("render_")]
        rows.append(dict(phase="gui_discovery_install_filter", start_us=5160, elapsed_us=20))
        result = profiler.profile(rows, measured, application_only=True)
        self.assertEqual(result["frame_parts_us"], [[20, 20, 960], [0, 30, 970]])
        summary = profiler.summarize([{**measured, **result}], application_only=True)
        self.assertEqual(summary["during_analysis"]["frame_parts"]["discovery"]["share_percent"], 2)
        self.assertEqual(summary["milestones"]["first"], {"ui_ms": 0.7})
        self.assertNotIn("open_during_first_render_ms", summary)
        with self.assertRaises(ValueError):
            profiler.profile(rows, measured)
        for t in (5130, 5141, 5165, 5199):
            with self.subTest(t=t), self.assertRaises(ValueError):
                more = rows + [dict(phase="gui_discovery_install_filter", start_us=t, elapsed_us=10)]
                profiler.profile(more, measured, application_only=True)
        measured["frames_us"][0][1] += 1
        with self.assertRaises(ValueError):
            profiler.profile(rows, measured, application_only=True)

    def test_incomplete_wrong_worker_or_impossible_timeline_fails(self):
        for phase, occurrence, field, value in (
            ("open", 0, "request", 0), ("graph", 0, "request", 1),
            ("reply_parse", 0, "peer", 9), ("reply_preflight_scan", 1, "value", 4),
            ("reply_reader_validation", 0, "elapsed_us", 100),
            ("gui_reply_adoption", 1, "start_us", 1305),
            ("render_frame", 4, "elapsed_us", 1100), ("render_paint", 0, "phase", "absent"),
            ("render_swap", 1, "phase", "absent"), ("render_tessellate", 4, "phase", "absent"),
            ("render_swap", 4, "elapsed_us", 600), ("render_paint", 3, "elapsed_us", 400),
            ("gui_frame_cpu", 8, "elapsed_us", 1), ("desktop_active", 1, "start_us", 4101),
        ):
            rows, measured = scenario()
            with self.subTest(phase=phase, field=field), self.assertRaises(ValueError):
                [r for r in rows if r["phase"] == phase][occurrence][field] = value
                profiler.profile(rows, measured)

    def test_hidden_window_or_extra_render_invalidates_active_intervals(self):
        rows, measured = scenario()
        rows.append(dict(phase="render_hidden", start_us=850, elapsed_us=50, request=0, value=0))
        profiler.profile(rows, measured)  # Initial window setup is allowed.
        for phase, start in (("render_hidden", 4850), ("render_frame", 5020), ("render_swap", 4850)):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                profiler.profile(rows + [dict(phase=phase, start_us=start, elapsed_us=20)], measured)


if __name__ == "__main__":
    unittest.main()
