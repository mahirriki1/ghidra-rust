"""Exercise the analysis regression gate through its public CLI."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("compare-analysis-baseline.py")


def report():
    doc = {
        "document_type": "linux_analysis_baseline", "schema_version": 1,
        "platform": "x86_64", "kernel": "6.12", "cpu_model": "test CPU",
        "logical_cpus_available": 4, "rustc": "rustc 1.98.1", "gcc": "gcc 14",
        "measurement_mode": "latency",
        "engine_fingerprint": "fixture engine", "sample_interval_ms": 10, "tree_source": "task_children",
        "harness_sha256": "a" * 64, "build_flags_sha256": "b" * 64,
        "worker_executable_sha256": "c" * 64, "sampler_executable_sha256": "d" * 64,
        "git_commit": "1" * 40, "worktree_dirty": False,
        "repeats": 3, "fixtures": ["small", "other"], "runs": [],
    }
    for i in range(1, 4):
        for name, digest in zip(doc["fixtures"], ("2", "3")):
            doc["runs"].append({
                "fixture": name, "repeat": i, "input_sha256": digest * 64,
                "input_bytes": 8192, "function_address": "0x401000", "B_function_address": "0x401080",
                "known_functions": 42, "confirmed_calls": 33, "analysis_partial": False,
                "graph_blocks": 5, "pseudocode_bytes": 100, "semantic_ranges": 7,
                "discovery_sha256": "4" * 64, "A_result_sha256": "5" * 64, "B_result_sha256": "6" * 64,
                "memory_samples": 12, "sampling_ms": 24, "max_processes": 3,
                "spawn_ms": 1, "open_ms": 5, "discover_ms": 50, "graph_ms": 2,
                "decompile_ms": 10, "through_decompile_ms": 100, "shutdown_ms": 2,
                "B_graph_miss_ms": 2, "B_decompile_miss_ms": 5,
                "observed_peak_sum_rss_kib": 100_000, "observed_peak_sum_pss_kib": 80_000,
                "cache_retained_memory": {"pss_kib": 75_000, "processes": 3},
                "client_after_close": {"pss_kib": 8000, "processes": 1},
                "cached_visits": {
                    "visits": 300, "worker_requests_on_hits": 0, "budget_bytes": 67108864,
                    "charged_bytes": 32_000, "p95_lookup_adoption_ms": 0.0003,
                },
            })
    return doc


class AnalysisBaselineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.before = report()
        self.after = copy.deepcopy(self.before)
        self.after.update(git_commit="2" * 40, worker_executable_sha256="e" * 64,
                          sampler_executable_sha256="f" * 64, worktree_dirty=True)

    def check(self, code, output="json", raw=None):
        base = self.root / "before.json"
        current = self.root / "after.json"
        base.write_text(json.dumps(self.before), encoding="utf-8")
        data = json.dumps(self.after).encode() if raw is None else raw
        current.write_bytes(data)
        result = subprocess.run(
            [sys.executable, "-I", SCRIPT, base, current, "--format", output],
            text=True, capture_output=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, code, result.stderr or result.stdout)
        self.assertEqual(current.read_bytes(), data)
        self.assertNotIn("Traceback", result.stderr)
        if code == 2:
            self.assertEqual(result.stdout, "")
            self.assertIn("Cannot compare", result.stderr)
            return result.stderr
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout) if output == "json" else result.stdout

    def test_new_build_one_outlier_and_fast_poll_noise_pass(self):
        for row in self.after["runs"]:
            row.update(through_decompile_ms=115, graph_ms=3.99, decompile_ms=2)
        self.after["runs"][0]["through_decompile_ms"] = 900
        result = self.check(0)
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["candidate"]["worktree_dirty"])
        self.assertEqual(result["results"][0]["metrics"]["through_decompile_ms"]["candidate"], 115)

    def test_noisy_reference_and_zero_denominator(self):
        for row, elapsed in zip(self.before["runs"][::2], [80, 100, 120]):
            row.update(through_decompile_ms=elapsed, discover_ms=0)
        for row in self.after["runs"][::2]:
            row.update(through_decompile_ms=150, discover_ms=0)
        metrics = self.check(0)["results"][0]["metrics"]
        self.assertEqual(metrics["through_decompile_ms"]["limit"], 160)
        self.assertIsNone(metrics["discover_ms"]["change_percent"])

    def test_sampling_cost_and_stable_partial_results_are_visible(self):
        for doc in (self.before, self.after):
            for row in doc["runs"][1::2]:
                row["analysis_partial"] = True
        for row in self.after["runs"]:
            row.update(memory_samples=15, sampling_ms=120)
        self.after["runs"][0]["sampling_ms"] = 900
        result = self.check(0)
        self.assertEqual(result["baseline"]["median_sample_cost_ms"], 2)
        self.assertEqual(result["candidate"]["median_sample_cost_ms"], 8)
        self.assertEqual([r["baseline_analysis_partial"] for r in result["results"]], [False, True])
        table = self.check(0, "table")
        self.assertIn("2.000 -> 8.000", table)
        self.assertIn("partial results for other\n", table)

    def test_overlapping_samples_produce_a_visible_warning(self):
        for row, elapsed in zip(self.after["runs"][::2], (150, 155, 85)):
            row["through_decompile_ms"] = elapsed
        metric = self.check(0)["results"][0]["metrics"]["through_decompile_ms"]
        self.assertTrue(metric["noisy_increase"])
        self.assertAlmostEqual(metric["higher_pair_fraction"], 2 / 3)
        self.assertIn("noisy increase in through_decompile_ms", self.check(0, "table"))

    def test_sustained_regression_survives_one_outlier_in_ten(self):
        for doc in (self.before, self.after):
            doc["repeats"] = 10
            doc["runs"] = [
                dict(row, repeat=i) for i in range(1, 11) for row in doc["runs"][:2]
            ]
        for row in self.after["runs"][::2]:
            row["through_decompile_ms"] = 135
        self.after["runs"][0]["through_decompile_ms"] = 90
        metric = self.check(1)["results"][0]["metrics"]["through_decompile_ms"]
        self.assertTrue(metric["regression"])
        self.assertEqual(metric["higher_pair_fraction"], 0.9)

    def test_slowdown_memory_growth_and_cache_regression_are_local(self):
        for row in self.after["runs"][1::2]:
            row["decompile_ms"] = 15
            row["observed_peak_sum_pss_kib"] += 9000
            row["client_after_close"]["pss_kib"] += 5000
            row["cached_visits"].update(p95_lookup_adoption_ms=0.005, charged_bytes=39000)
        result = self.check(1)
        self.assertEqual(result["failed_fixtures"], 1)
        metrics = result["results"][1]["metrics"]
        self.assertEqual({k for k, m in metrics.items() if m["regression"]}, {
            "decompile_ms", "cached_visits.p95_lookup_adoption_ms", "cached_visits.charged_bytes",
            "observed_peak_sum_pss_kib", "client_after_close.pss_kib",
        })
        text = self.check(1, "table")
        self.assertIn("decompile_ms", text)
        self.assertIn("dirty", text)
        self.assertIn("FAIL", text)

    def test_even_one_output_change_fails_despite_faster_timing_and_matching_counts(self):
        for row in self.after["runs"]:
            row["through_decompile_ms"] = 80
        self.after["runs"][2].update(B_result_sha256="7" * 64, discovery_sha256="9" * 64)
        self.after["runs"][4]["analysis_partial"] = True
        changes = self.check(1)["results"][0]["output_changes"]
        self.assertEqual(changes, {"B_result_sha256": [2], "discovery_sha256": [2],
                                   "analysis_partial": [3]})

    def test_unstable_reference_is_unusable(self):
        self.before["runs"][2]["confirmed_calls"] = 34
        self.assertIn("unstable reference", self.check(2))

    def test_mismatched_contexts_and_inputs_fail_closed(self):
        for key, value in [
            ("kernel", "6.13"), ("gcc", "gcc 15"), ("cpu_model", "different CPU"),
            ("tree_source", "parent_ids"), ("measurement_mode", "memory"),
            ("sample_interval_ms", 20), ("harness_sha256", "f" * 64),
            ("build_flags_sha256", "1" * 64), ("engine_fingerprint", "new engine"),
        ]:
            with self.subTest(key=key):
                self.after = report()
                self.after[key] = value
                self.assertIn(key, self.check(2))
        for key, value in [
            ("input_sha256", "f" * 64), ("input_bytes", 8193),
            ("function_address", "0x401001"), ("B_function_address", "0x401081"),
        ]:
            with self.subTest(key=key):
                self.after = report()
                self.after["runs"][4][key] = value
                self.assertIn(key, self.check(2))

    def test_partial_duplicate_reordered_or_short_samples_are_rejected(self):
        for order in ([0, 1, 2], [0, 1, 1, 3, 4, 5], [3, 4, 5, 0, 1, 2], []):
            with self.subTest(order=order):
                self.after["runs"] = [self.before["runs"][i] for i in order]
                self.check(2)
        self.after.update(repeats=1, runs=self.before["runs"][:2])
        self.assertIn("repetitions", self.check(2))

    def test_cache_workload_and_fixture_labels_must_match(self):
        self.after["runs"][0]["cached_visits"]["visits"] = 270
        self.assertIn("visits", self.check(2))
        self.after = report()
        self.after["fixtures"][0] = "renamed"
        for row in self.after["runs"][::2]:
            row["fixture"] = "renamed"
        self.assertIn("incompatible fixtures", self.check(2))

    def test_missing_metric_or_bad_type_never_defaults_to_zero(self):
        del self.after["runs"][0]["cached_visits"]["charged_bytes"]
        self.assertIn("missing cached_visits.charged_bytes", self.check(2))
        self.after = report()
        self.after["runs"][0]["observed_peak_sum_pss_kib"] = "80000"
        self.assertIn("invalid observed_peak_sum_pss_kib", self.check(2))

    def test_invalid_samples_and_incomplete_memory_are_rejected(self):
        for key, value in [
            ("graph_ms", True), ("repeat", True), ("graph_ms", -0.1), ("graph_ms", 1e-320),
            ("analysis_partial", 0), ("A_result_sha256", "bad"),
            ("max_processes", 1), ("observed_peak_sum_pss_kib", 0),
            ("memory_samples", 0), ("sampling_ms", -1), ("cached_visits", None),
            ("cache_retained_memory", {"pss_kib": 8000, "processes": 1}),
        ]:
            with self.subTest(key=key):
                self.after = report()
                self.after["runs"][0][key] = value
                self.check(2)
        self.after = report()
        self.after["runs"][0]["cached_visits"]["worker_requests_on_hits"] = 1
        self.assertIn("cache hit", self.check(2))

    def test_corrupt_or_unsupported_report_is_never_a_pass(self):
        for data in (b"", b"{}", b'{"x":1,"x":2}', b'{"x": NaN}', b'{"x":1e999}',
                     b"[" * 2000 + b"]" * 2000, b" " * (4 * 1024 * 1024 + 1)):
            with self.subTest(prefix=data[:16]):
                self.check(2, raw=data)
        self.after["schema_version"] = 2
        self.check(2)


if __name__ == "__main__":
    unittest.main()
