"""Check paired worker comparisons without executing an external binary."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("engine", Path(__file__).with_name("profile-engine.py"))
engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(engine)


class EngineProfile(unittest.TestCase):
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

    def test_image_ownership_can_change_between_builds_but_not_within_a_build(self):
        rows = [("same", {"open": 90}, {"duplicate_bytes": n}) for n in (1, 2, 2, 1, 1, 2)]
        result, _ = self.compare(rows)
        self.assertEqual(result["worker_image_payloads"], [{"duplicate_bytes": 2}, {"duplicate_bytes": 1}])
        with self.assertRaisesRegex(ValueError, "unstable image ownership"):
            self.compare(rows[:-1] + [rows[0]])
