"""Check paired worker comparisons without executing an external binary."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("engine", Path(__file__).with_name("profile-engine.py"))
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class EngineProfile(unittest.TestCase):
    def production_trace(self):
        records = []

        def emit(phase, start, elapsed=0, request=0, peer=0, value=0):
            records.append(dict(phase=phase, start_us=start, elapsed_us=elapsed,
                                request=request, peer=peer, value=value, pid=19,
                                panicking=False, dropped=0))

        emit("trace_started", 0)
        emit("worker_spawn", 10, 20, value=37)
        emit("worker_start", 5, 35, value=37)
        for n, name in enumerate(("open", "graph", "decompile"), 1):
            start = n * 1000
            emit(name, start, request=n)
            emit("request_send", start, 3, request=n)
            emit("reply_reader_validation", start + 100 * n, 7, request=n, peer=37)
        emit("trace_health", 4000, value=len(records))
        return records

    def test_client_trace_includes_process_creation_and_stops_at_the_reader(self):
        pid, times = engine.client_times(self.production_trace(), 19)
        self.assertEqual(pid, 37)
        self.assertEqual(times, dict(worker_start=0.035, worker_spawn=0.020,
                                     open_to_reader=0.107, graph_to_reader=0.207, decompile_to_reader=0.307))

    def test_incomplete_worker_mixed_identity_and_overlapping_requests_fail(self):
        for phase, key, value in (("worker_spawn", "value", 12), ("trace_health", "value", 3),
                                  ("graph", "start_us", 1010), ("reply_reader_validation", "peer", 18),
                                  ("request_send", "request", 2), ("decompile", "pid", 37),
                                  ("reply_reader_validation", "dropped", 1), ("open", "phase", "other")):
            rows = self.production_trace()
            next(row for row in rows if row["phase"] == phase)[key] = value
            with self.subTest(phase=phase, key=key), self.assertRaises(ValueError):
                engine.client_times(rows, 19)

    def test_open_stages_match_the_first_reply_and_verify_the_delimiter(self):
        worker = [dict(phase=phase, request=1, elapsed_us=85, value=0)
                  for phase in ("open_read", "open_metadata_hash", "open_pe_parse", "inventory_rebuild",
                                "open_symbol_names", "reply_write_flush")]
        worker.append(dict(phase="reply_encode", request=1, elapsed_us=11, value=341))
        client = [dict(phase="reply_parse", request=1, elapsed_us=21, value=342),
                  dict(phase="reply_parse", request=2, elapsed_us=400, value=4096)]
        detail = engine.open_details(worker, client)
        self.assertEqual(detail["reply_parse"], 0.021)
        self.assertEqual(detail["reply_encode"], 0.011)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            engine.open_details(worker + worker[-1:], client)
        client[0]["value"] -= 1
        with self.assertRaisesRegex(ValueError, "frame lengths"):
            engine.open_details(worker, client)

    def compare(self, measurements):
        with patch.object(engine.desktop, "fixture", return_value=(None, {"branch": 10, "input_sha256": "hash"})), \
             patch.object(engine.desktop, "digest", return_value="hash"), \
             patch.object(engine, "measure", side_effect=measurements) as measure:
            result = engine.compare(["before", "after"], 2, None, "sample")
            return result, [call.args[0] for call in measure.call_args_list]

    def test_warmup_is_checked_but_not_timed_and_order_alternates(self):
        measurements = [("reply", {"open": ms}, None) for ms in (400, 500, 80, 60, 70, 90)]
        result, order = self.compare(measurements)
        self.assertEqual(order, ["after", "before", "before", "after", "after", "before"])
        self.assertEqual(result["medians_ms"], [{"open": 85}, {"open": 65}])

    def test_changed_reply_rejects_faster_measurement(self):
        rows = [("same", {"open": 90}, None)] * 6
        for index in (0, 3, 5):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "replies differ"):
                self.compare(rows[:index] + [("changed", {"open": 10}, None)] + rows[index + 1:])

    def test_compatibility_reuses_the_same_file_and_does_not_mix_timings(self):
        fixture = Path("only-this-file.exe")
        info = {"branch": 10, "input_sha256": "hash"}
        clients = [("current", "after"), ("current", "before"), ("current", "before"),
                   ("current", "after"), ("older", "before"), ("older", "after")]
        for mismatch in (None, 4, 5):
            rows = [("different" if n == mismatch else "same",
                     {"open": 100 if n >= 4 else 2}, {"registry_bytes": int(n < 4)}, 10)
                    for n in range(len(clients))]
            with self.subTest(mismatch=mismatch), patch.object(engine.desktop, "fixture",
                    return_value=(fixture, info)) as make, patch.object(engine.desktop, "digest",
                    return_value="hash"), patch.object(engine, "measure_client", side_effect=rows) as run:
                if mismatch is not None:
                    with self.assertRaisesRegex(ValueError, "compatibility client replies differ"):
                        engine.compare(["before", "after"], 1, None, "sample", "current", "older")
                    continue
                result = engine.compare(["before", "after"], 1, None, "sample", "current", "older")
                make.assert_called_once()
                self.assertEqual([c.args for c in run.call_args_list],
                                 [(driver, exe, fixture, 10) for driver, exe in clients])
                self.assertEqual(result["runs_ms"], [[{"open": 2}], [{"open": 2}]])
                self.assertEqual(len(result["compatibility"]), 2)

    def test_image_ownership_can_change_between_builds_but_not_within_a_build(self):
        rows = [("same", {"open": 90}, {"duplicate_bytes": n}) for n in (1, 2, 2, 1, 1, 2)]
        result, _ = self.compare(rows)
        self.assertEqual(result["worker_image_payloads"], [{"duplicate_bytes": 2}, {"duplicate_bytes": 1}])
        with self.assertRaisesRegex(ValueError, "unstable image ownership"):
            self.compare(rows[:-1] + [rows[0]])

    def test_client_pairs_fix_the_worker_and_keep_timings_and_registry_sizes_separate(self):
        fixture = Path("only-this-file.exe")
        info = {"branch": 10, "input_sha256": "hash"}
        with self.assertRaisesRegex(ValueError, "fixed worker"):
            engine.compare(["older", "current"], 2, None, "sample", "new", "old", pair_clients=True)
        sequence = ["new", "old", "old", "new", "new", "old"]
        rows = [("same", {"open": 100 if i < 2 else i}, {"registry_bytes": int(driver == "new")}, i)
                for i, driver in enumerate(sequence)]
        with patch.object(engine.desktop, "fixture", return_value=(fixture, info)) as make, \
                patch.object(engine.desktop, "digest", return_value="hash"), \
                patch.object(engine, "measure_client", side_effect=rows) as run:
            result = engine.compare(["fixed", "fixed"], 2, None, "sample", "new", "old", pair_clients=True)
        make.assert_called_once()
        self.assertEqual([c.args for c in run.call_args_list], [(d, "fixed", fixture, 10) for d in sequence])
        self.assertEqual(result["runs_ms"], [[{"open": 2}, {"open": 5}], [{"open": 3}, {"open": 4}]])
        self.assertEqual(result["worker_image_payloads"], [{"registry_bytes": 0}, {"registry_bytes": 1}])
        self.assertEqual(result["compatibility"], [])
