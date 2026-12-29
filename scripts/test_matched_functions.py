"""Reject unlike Ghidra/Rust coverage before producing comparative timing."""

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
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
        self.assertEqual(matched.compare(rows)["ghidra"]["wall_ms"]["median"], 90)

    def test_equal_counts_with_changed_bytes_or_addresses_cannot_compare(self):
        for altered in (["12", "90"], ["13", "c3"]):
            self.ghidra["functions"][0]["instructions"][1] = altered
            with self.subTest(altered=altered), self.assertRaisesRegex(ValueError, "different instruction"):
                matched.compare(self.runs())

    def test_cached_failed_unstable_or_incomplete_outputs_cannot_compare(self):
        rows = self.runs()
        other = copy.deepcopy(rows)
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

    def test_repeated_or_overlapping_instructions_fail_even_if_both_tools_agree(self):
        for pc in (16, 17):
            with self.subTest(pc=pc), self.assertRaisesRegex(ValueError, "overlapping"):
                matched.evidence(16, [(16, b"\x31\xc0"), (pc, b"\xc3")], "return 0;")
