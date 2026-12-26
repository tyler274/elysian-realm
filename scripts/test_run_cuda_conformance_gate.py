#!/usr/bin/env python3
"""Unit tests for scripts/run-cuda-conformance-gate.py (DAB-1456)."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-cuda-conformance-gate.py"
BASELINE = ROOT / "tests" / "cuda-conformance-baseline.json"

spec = importlib.util.spec_from_file_location("run_cuda_conformance_gate", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules["run_cuda_conformance_gate"] = mod
spec.loader.exec_module(mod)


class CudaConformanceGateTests(unittest.TestCase):
    def test_repo_baseline_valid(self) -> None:
        doc = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(mod.validate_baseline(doc), [])

    def test_ratchet_rejects_regressions_and_fabrication(self) -> None:
        base = json.loads(BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(mod.evaluate_ratchet(base, base), (True, []))

        drop = copy.deepcopy(base)
        drop["host_crates"]["elysian-cuda-ecosystem"]["passed"] -= 1
        ok, errs = mod.evaluate_ratchet(base, drop)
        self.assertFalse(ok)
        self.assertTrue(any("elysian-cuda-ecosystem" in e for e in errs))

        fail_up = copy.deepcopy(base)
        fail_up["host_crates"]["elysian-onnx-cuda-conformance"]["failed"] = 1
        ok, errs = mod.evaluate_ratchet(base, fail_up)
        self.assertFalse(ok)
        self.assertTrue(any("failed" in e for e in errs))

        fab = copy.deepcopy(base)
        fab["external_suites"]["cuda_samples"]["passed"] = 3
        self.assertNotEqual(mod.validate_baseline(fab), [])

        no_ev = copy.deepcopy(base)
        s = no_ev["external_suites"]["pytorch_cuda_parity"]
        s["status"] = "executed"
        s["passed"] = 1
        self.assertNotEqual(mod.validate_baseline(no_ev), [])

        bad_abi = copy.deepcopy(base)
        bad_abi["external_suites"]["voicebox_llm_inference"]["abi_modes"] = ["cu130"]
        self.assertNotEqual(mod.validate_baseline(bad_abi), [])


if __name__ == "__main__":
    unittest.main()
