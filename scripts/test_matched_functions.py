"""Reject unlike Ghidra/Rust coverage before producing comparative timing."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location("matched", Path(__file__).with_name("benchmark-functions.py"))
matched = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matched)


class MatchedFunctions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "result"
        self.sha = "a" * 64
        self.rust = [
            dict(kind="info", use_debug_info=False, info=dict(architecture="x86-64", sha256=self.sha, format="PE")),
            dict(kind="function", analysis=dict(
                view=dict(address=16, warnings=[], blocks=[
                    dict(instructions=[dict(address=18, bytes=[195])]),
                    dict(instructions=[dict(address=16, bytes=[49, 192])])]),
                text="int f(void) { return 0; }", graph_origin="computed", decompiled_origin="computed",
                cache_hit=False))]
        self.ghidra = dict(version="12.2", language="x86:LE:64:default", sha256=self.sha.upper(),
                          functions=[dict(address="10", instructions=[["10", "31c0"], ["12", "c3"]],
                                          text="int f() { return 0; }")])

    def rust_evidence(self):
        rows = [json.dumps(dict(id=i, api_version=1, result=data)) + "\n" for i, data in enumerate(self.rust, 1)]
        self.path.write_bytes("".join(rows).encode())
        return matched.rust_export(self.path, self.sha, [16], "pe")

    def java_evidence(self):
        self.path.write_bytes(json.dumps(self.ghidra).encode())
        return matched.java_export(self.path, self.sha, [16])[0]

    def runs(self):
        return [dict(tool="rust", evidence=self.rust_evidence(), wall_ms=100, repeat=1),
                dict(tool="ghidra", evidence=self.java_evidence(), wall_ms=90, repeat=1)]

    def test_same_instructions_can_have_different_block_order_and_decompiler_text(self):
        rows = self.runs()
        self.assertNotEqual(rows[0]["evidence"][0]["c_sha256"], rows[1]["evidence"][0]["c_sha256"])
        summary = matched.compare(rows)
        self.assertEqual(summary["ghidra"]["wall_ms"]["median"], 90)
        self.assertEqual(summary["rust"]["functions"], 1)
        self.assertEqual(summary["ghidra"]["instructions"], 2)
        self.assertEqual(summary["rust"]["functions_per_second"]["median"], 10)

    def test_rates_require_valid_elapsed_time_and_matched_work(self):
        rows = self.runs()
        for invalid in (0, -0.1, float("nan"), float("inf"), True):
            rows[0]["wall_ms"] = invalid
            with self.subTest(ms=invalid), self.assertRaisesRegex(ValueError, "duration"):
                matched.compare(rows)
        for row in rows:
            row["evidence"] = []
        with self.assertRaisesRegex(ValueError, "coverage"):
            matched.compare(rows)

    def test_equal_counts_with_changed_bytes_or_addresses_cannot_compare(self):
        for altered in (["12", "90"], ["13", "c3"]):
            self.ghidra["functions"][0]["instructions"][1] = altered
            with self.subTest(altered=altered), self.assertRaisesRegex(ValueError, "different instruction"):
                matched.compare(self.runs())

    def test_imported_entry_without_the_rest_of_the_function_cannot_compare(self):
        # A PE export's placeholder body can still produce non-empty C.
        self.ghidra["functions"][0]["instructions"] = [["10", "31c0"]]
        with self.assertRaisesRegex(ValueError, "different instruction"):
            matched.compare(self.runs())

    def test_cached_failed_unstable_or_incomplete_outputs_cannot_compare(self):
        rows = self.runs()
        other = copy.deepcopy(rows)
        for row in other:
            row["repeat"] = 2
        other[1]["evidence"][0]["c_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "unstable"):
            matched.compare(rows + other)
        self.rust[1]["analysis"]["cache_hit"] = True
        with self.assertRaisesRegex(ValueError, "cached"):
            self.rust_evidence()
        self.ghidra["functions"][0]["text"] = ""
        with self.assertRaisesRegex(ValueError, "missing"):
            self.java_evidence()
        self.ghidra["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "input"):
            self.java_evidence()

    def test_reports_cannot_mix_launch_pairs_or_memory_modes(self):
        rows = self.runs()
        rows[0]["repeat"] = 2
        with self.assertRaisesRegex(ValueError, "unpaired"):
            matched.compare(rows)
        rows[0]["repeat"] = 1
        rows[1]["resources"] = {}
        with self.assertRaisesRegex(ValueError, "mixed"):
            matched.compare(rows)

    def test_trusted_input_is_staged_separately_and_requires_bounded_explicit_entries(self):
        self.path.write_bytes(b"trusted local test bytes")
        args = SimpleNamespace(input=self.path, kind="pe", addresses="0x140001000,140002000",
                               eight_functions=False)
        binary, entries, kind = matched.stage_input(args, self.path.parent)
        self.assertEqual((entries, kind), ([0x140001000, 0x140002000], "pe"))
        self.assertEqual(binary.read_bytes(), self.path.read_bytes())
        self.assertFalse(self.path.samefile(binary))
        for bad in ("10,10", "-1", "8000000000000000", "1,2,3,4,5,6,7,8,9", None):
            args.addresses = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                matched.stage_input(args, self.path.parent)

    def test_extra_symbols_require_a_generated_inventory(self):
        args = SimpleNamespace(input=None, case="sample", kind=None, addresses=None, eight_functions=True)
        with self.assertRaisesRegex(ValueError, "expanded"):
            matched.stage_input(args, self.path.parent)
        args.input, args.kind, args.addresses = self.path, "pe", "1000"
        with self.assertRaisesRegex(ValueError, "explicit"):
            matched.stage_input(args, self.path.parent)

    @unittest.skipUnless(os.environ.get("GHIDRA_RUST_TEST_PERF_FIXTURES") == "1",
                         "opt in to compiling the generated x86-64 fixture")
    def test_generated_eight_function_case_replays_as_a_trusted_external_input(self):
        args = SimpleNamespace(input=None, case="expanded", kind=None, addresses=None, eight_functions=True)
        binary, entries, kind = matched.stage_input(args, self.path.parent)
        self.assertEqual(len(set(entries)), 8)
        args.eight_functions = False
        args.input, args.kind = binary, kind
        args.addresses = ",".join(f"{a:x}" for a in entries)
        staged, replay, fmt = matched.stage_input(args, self.path.parent)
        self.assertEqual((entries, kind), (replay, fmt))
        self.assertFalse(binary.samefile(staged))
        self.assertEqual(matched.desktop.digest(staged), matched.desktop.digest(binary))

    @unittest.skipUnless(os.environ.get("GHIDRA_RUST_TEST_PERF_FIXTURES") == "1",
                         "opt in to compiling the generated x86-64 fixtures")
    def test_sparse_and_dense_have_the_same_eight_targets_and_different_payloads(self):
        args = SimpleNamespace(input=None, case="medium", kind=None, addresses=None, eight_functions=True)
        sparse, entries, kind = matched.stage_input(args, self.path.parent)
        args.case = "dense"
        dense, targets, fmt = matched.stage_input(args, self.path.parent)
        self.assertEqual((entries, kind, sparse.stat().st_size), (targets, fmt, dense.stat().st_size))
        self.assertNotEqual(matched.desktop.digest(sparse), matched.desktop.digest(dense))

    def test_both_tools_receive_the_same_ordered_entries_without_auto_analysis(self):
        base = self.path.parent
        for tool in matched.TOOLS:
            folder = base / tool
            folder.mkdir()
            cmd, env, stdin = matched.commands(folder, tool, "rust.exe", ["java"], self.path,
                                               "pe", self.sha, [0x30, 0x10])
            self.assertEqual(env["HOME"], str(folder))
            if tool == "rust":
                self.assertEqual(cmd, ["rust.exe", "--binary", self.path, "--no-debug-info"])
                commands = [json.loads(line)["command"] for line in stdin.read_bytes().splitlines()]
                self.assertEqual(commands, [dict(kind="info"), dict(kind="function", address=48),
                                            dict(kind="function", address=16)])
            else:
                self.assertIn("-noanalysis", cmd)
                self.assertIn("-readOnly", cmd)
                self.assertEqual(cmd[cmd.index("-loader-loadLibraries") + 1], "false")
                index = cmd.index("-postScript")
                self.assertEqual(cmd[index+1:index+6], ["MatchedFunctions.java", folder / "output.json",
                                                         self.sha, "30", "10"])
                self.assertEqual((folder / "scripts" / matched.SCRIPT.name).read_bytes(),
                                 matched.SCRIPT.read_bytes())

    def test_repeated_or_overlapping_instructions_fail_even_if_both_tools_agree(self):
        for pc in (16, 17):
            with self.subTest(pc=pc), self.assertRaisesRegex(ValueError, "overlapping"):
                matched.evidence(16, [(16, b"\x31\xc0"), (pc, b"\xc3")], "return 0;")

    def test_x86_instruction_must_fit_entirely_in_the_address_space(self):
        last = 2**64 - 1
        self.assertEqual(matched.evidence(last, [(last, b"\xc3")], "return;")["instructions"], 1)
        with self.assertRaisesRegex(ValueError, "invalid x86"):
            matched.evidence(last, [(last, b"\x31\xc0")], "return 0;")

    def test_reject_ambiguous_api_responses_even_when_the_result_looks_valid(self):
        self.rust_evidence()
        valid = self.path.read_bytes()
        for change in (b'"id": true', b'"id": 1.0', b'"id": 7, "id": 1', b'"error": {}, "id": 1'):
            self.path.write_bytes(valid.replace(b'"id": 1', change, 1))
            with self.subTest(change=change), self.assertRaises(ValueError):
                matched.rust_export(self.path, self.sha, [16], "pe")
        self.java_evidence()
        self.path.write_bytes(b'{"functions": [],' + self.path.read_bytes()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            matched.java_export(self.path, self.sha, [16])

    def test_invalid_flags_are_not_evidence_of_a_fresh_computation(self):
        for container, key in ((self.rust[0], "use_debug_info"), (self.rust[1]["analysis"], "cache_hit"),
                               (self.rust[1]["analysis"]["view"], "warnings")):
            previous = container[key]
            container[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.rust_evidence()
            container[key] = previous
