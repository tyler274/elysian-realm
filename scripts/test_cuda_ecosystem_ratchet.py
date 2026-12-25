#!/usr/bin/env python3
"""Unit tests for scripts/cuda_ecosystem_ratchet.py."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import cuda_ecosystem_ratchet as ratchet  # noqa: E402


def make_base() -> dict:
    return {
        "schema_version": 1,
        "max_xfail": 1,
        "max_fail": 0,
        "suites": [
            {
                "domain": "cuda-samples",
                "suite_id": "0_Introduction",
                "backend": "lavapipe",
                "status": "pass",
            },
            {
                "domain": "onnxruntime",
                "suite_id": "onnxruntime-cuda-ep",
                "backend": "lavapipe",
                "status": "xfail",
            },
        ],
    }


class CudaEcosystemRatchetTests(unittest.TestCase):
    def test_baseline_passes_against_itself(self) -> None:
        base = make_base()
        verdict = ratchet.validate_ratchet(base, copy.deepcopy(base))
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["regressions"], [])
        self.assertEqual(verdict["improvements"], [])

    def test_xfail_to_pass_improvement_allowed(self) -> None:
        base = make_base()
        obs = copy.deepcopy(base)
        obs["suites"][1]["status"] = "pass"
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertTrue(verdict["ok"])
        self.assertEqual(len(verdict["improvements"]), 1)
        self.assertEqual(verdict["counts"]["xfail"], 0)

    def test_new_passing_suite_allowed(self) -> None:
        base = make_base()
        obs = copy.deepcopy(base)
        obs["suites"].append(
            {
                "domain": "first-party",
                "suite_id": "voicebox-rs",
                "backend": "lavapipe",
                "status": "pass",
            }
        )
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["counts"]["pass"], 2)

    def test_pass_to_fail_xfail_skipped_rejected(self) -> None:
        base = make_base()
        for bad_status in ("fail", "xfail", "skipped"):
            obs = copy.deepcopy(base)
            obs["suites"][0]["status"] = bad_status
            verdict = ratchet.validate_ratchet(base, obs)
            self.assertFalse(verdict["ok"], f"expected failure for pass->{bad_status}")
            self.assertEqual(len(verdict["regressions"]), 1)

    def test_xfail_to_fail_and_skipped_rejected(self) -> None:
        base = make_base()
        for bad_status in ("fail", "skipped"):
            obs = copy.deepcopy(base)
            obs["suites"][1]["status"] = bad_status
            verdict = ratchet.validate_ratchet(base, obs)
            self.assertFalse(verdict["ok"], f"expected failure for xfail->{bad_status}")

    def test_new_xfail_exceeding_ceiling_rejected(self) -> None:
        base = make_base()
        obs = copy.deepcopy(base)
        obs["suites"].append(
            {
                "domain": "pytorch",
                "suite_id": "pytorch-test-cuda",
                "backend": "lavapipe",
                "status": "xfail",
            }
        )
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertFalse(verdict["ok"])
        self.assertTrue(verdict["xfail_ceiling_exceeded"])

    def test_new_fail_exceeding_ceiling_rejected(self) -> None:
        base = make_base()
        obs = copy.deepcopy(base)
        obs["suites"].append(
            {
                "domain": "pytorch",
                "suite_id": "pytorch-test-cuda",
                "backend": "lavapipe",
                "status": "fail",
            }
        )
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertFalse(verdict["ok"])
        self.assertTrue(verdict["fail_ceiling_exceeded"])

    def test_dropped_baseline_suite_rejected(self) -> None:
        base = make_base()
        obs = copy.deepcopy(base)
        obs["suites"].pop(0)
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertFalse(verdict["ok"])
        self.assertIsNone(verdict["regressions"][0]["observed"])

    def test_schema_errors_rejected(self) -> None:
        bad_status = make_base()
        bad_status["suites"][0]["status"] = "bogus"
        with self.assertRaises(ratchet.RatchetSchemaError):
            ratchet.parse_snapshot(bad_status, "bad")

        dup = make_base()
        dup["suites"].append(copy.deepcopy(dup["suites"][0]))
        with self.assertRaises(ratchet.RatchetSchemaError):
            ratchet.parse_snapshot(dup, "dup")

        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "bad.json"
            bad_file.write_text("{not json", encoding="utf-8")
            rc = ratchet.main(["--baseline", str(bad_file), "--observed", str(bad_file)])
            self.assertEqual(rc, 2)

    def test_repo_baseline_manifest_complete_and_self_consistent(self) -> None:
        baseline_path = REPO_ROOT / "formal" / "cuda-ecosystem-ratchet.json"
        data = ratchet.load_json_file(baseline_path)
        verdict = ratchet.validate_ratchet(data, data)
        self.assertTrue(verdict["ok"])
        self.assertEqual(len(data["backends"]), 6)
        self.assertEqual(len(data["cuda_samples_categories"]), 8)
        self.assertEqual(len(data["frameworks"]), 2)
        self.assertEqual(
            data["first_party_workloads"],
            ["voicebox-rs", "calibre-rs", "elysian-studio", "elysian-llm-router"],
        )
        self.assertEqual(verdict["counts"]["xfail"], data["max_xfail"])
        self.assertEqual(verdict["counts"]["fail"], data["max_fail"])
        rc = ratchet.main(
            ["--baseline", str(baseline_path), "--observed", str(baseline_path)]
        )
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
