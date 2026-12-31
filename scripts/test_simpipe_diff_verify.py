#!/usr/bin/env python3
"""Unit tests for scripts/simpipe_diff_verify.py (DAB-3465, M56.2)."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "simpipe_diff_verify.py"
FIXTURE = ROOT / "tests" / "fixtures" / "simpipe_diff_traces.json"

_SPEC = importlib.util.spec_from_file_location("simpipe_diff_verify", SCRIPT)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)


class SimpipeDiffVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = _MOD.load_strict_json(FIXTURE.read_bytes())

    def test_self_test_and_fixture_digest_stability(self) -> None:
        s1 = _MOD.verify_trace_bundle(self.doc)
        s2 = _MOD.run_self_test()
        self.assertEqual(s1, s2)
        self.assertEqual(s1["verified"], 4)
        arches = [r["arch"] for r in s1["results"]]
        self.assertEqual(arches, ["riscv64gc", "riscv64gcv", "aarch64", "x86-64"])

    def test_rejects_duplicate_and_unknown_keys(self) -> None:
        with self.assertRaises(_MOD.TraceError):
            _MOD.load_strict_json(b'{"schema_version":1,"schema_version":1,"traces":[]}')
        bad = copy.deepcopy(self.doc)
        bad["extra"] = 1
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad)

    def test_rejects_rv64_class_seq_trap_and_x0_drift(self) -> None:
        bad = copy.deepcopy(self.doc)
        bad["traces"][0]["steps"][0]["insn_word"] = 0x00000073
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad)

        bad_seq = copy.deepcopy(self.doc)
        bad_seq["traces"][0]["steps"][1]["seq"] = 5
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_seq)

        bad_trap = copy.deepcopy(self.doc)
        bad_trap["traces"][0]["steps"][5]["ecall_raised"] = False
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_trap)

        bad_hw = copy.deepcopy(self.doc)
        bad_hw["traces"][0]["hwprobe_ima_ext_0"] = 7
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_hw)

    def test_rejects_rvv_aarch64_and_x86_64_violations(self) -> None:
        bad_rvv = copy.deepcopy(self.doc)
        bad_rvv["traces"][1]["rvv"]["sew_bits"] = 128
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_rvv)

        bad_a64 = copy.deepcopy(self.doc)
        bad_a64["traces"][2]["steps"][1]["rd_value"] = 999
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_a64)

        bad_pat = copy.deepcopy(self.doc)
        bad_pat["traces"][3]["pat_types"][0] = 2
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_pat)

        bad_cr3 = copy.deepcopy(self.doc)
        bad_cr3["traces"][3]["cr3_pa"] = 0x1001
        with self.assertRaises(_MOD.TraceError):
            _MOD.verify_trace_bundle(bad_cr3)

        self.assertEqual(json.loads(FIXTURE.read_text(encoding="utf-8"))["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
