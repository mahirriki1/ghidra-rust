"""Reject incomplete or mismatched work before comparing elapsed times."""

import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("hot_paths", Path(__file__).with_name("benchmark-hot-paths.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class HotPathTests(unittest.TestCase):
    def test_probe_counts_and_results_are_required_once(self):
        lines = [f"hot_path {key} {count} 250000" for key, count in probe.WORK.items()]
        rows = [*lines, "cache_survivors 2048", "index_capacity ordered 262144", "index_capacity mixed 655360"]
        parsed = probe.parse("\n".join(rows))
        self.assertEqual(parsed["milliseconds"]["worker_bytes"], 0.25)
        self.assertEqual(parsed["mib_per_second"], dict.fromkeys(probe.BYTE_WORK, 32000))
        self.assertEqual(parsed["index_capacity_bytes"], dict(ordered=262144, mixed=655360))
        self.assertEqual(parsed["cache_survivors"], 2048)
        for invalid in [rows[1:], rows[:-1], [*rows, rows[0]], [*rows, rows[-1]],
                        [*rows, "hot_path other 1 1"], ["hot_path literal 8388608 0", *rows[1:]],
                        ["hot_path literal 1 250000", *rows[1:]], [*lines, *rows[-2:]],
                        [*lines, "cache_survivors 99999", *rows[-2:]],
                        [*rows[:-1], "index_capacity mixed 256"], [*rows[:-1], rows[-2]]]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                probe.parse("\n".join(invalid))
