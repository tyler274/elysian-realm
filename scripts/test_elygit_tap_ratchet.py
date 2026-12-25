#!/usr/bin/env python3
"""Unit tests for scripts/elygit_tap_ratchet.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elygit_tap_ratchet as ratchet


def _sample_snapshot(status: str = "skipped", zero_c: int = 0) -> dict:
    return {
        "schema_version": 1,
        "max_xfail": 0,
        "max_fail": 0,
        "min_pass_rate_bps": 0,
        "zero_c_violations": zero_c,
        "suites": [
            {
                "id": "t0000",
                "name": "t0000-basic.sh",
                "category": "core",
                "target_crate": "elygit-core",
                "status": status,
            }
        ],
    }


class TestElygitTapRatchet(unittest.TestCase):
    def test_repo_baseline_passes_self_check(self) -> None:
        baseline_path = Path(__file__).resolve().parent.parent / "formal" / "elygit-tap-ratchet.json"
        data = ratchet.load_json_file(baseline_path)
        verdict = ratchet.validate_ratchet(data, data)
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["zero_c_violations"], 0)
        self.assertEqual(verdict["counts"]["fail"], 0)

    def test_improvement_allowed(self) -> None:
        base = _sample_snapshot("skipped")
        obs = _sample_snapshot("pass")
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertTrue(verdict["ok"])
        self.assertEqual(len(verdict["improvements"]), 1)
        self.assertEqual(verdict["pass_rate_bps"], 10_000)

    def test_regression_rejected(self) -> None:
        base = _sample_snapshot("pass")
        base["min_pass_rate_bps"] = 10_000
        obs = _sample_snapshot("fail")
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertFalse(verdict["ok"])
        self.assertEqual(len(verdict["regressions"]), 1)
        self.assertTrue(verdict["fail_ceiling_exceeded"])
        self.assertTrue(verdict["rate_below_floor"])

    def test_missing_suite_and_zero_c_rejected(self) -> None:
        base = _sample_snapshot("skipped")
        obs = _sample_snapshot("skipped", zero_c=1)
        obs["suites"] = []
        verdict = ratchet.validate_ratchet(base, obs)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["regressions"][0]["observed"], None)
        self.assertEqual(verdict["zero_c_violations"], 1)

    def test_schema_errors_fail_closed(self) -> None:
        bad_dup = _sample_snapshot("skipped")
        bad_dup["suites"].append(bad_dup["suites"][0])
        with self.assertRaises(ratchet.RatchetSchemaError):
            ratchet.parse_snapshot(bad_dup, "bad_dup")

        bad_rate = _sample_snapshot("skipped")
        bad_rate["min_pass_rate_bps"] = 10_001
        with self.assertRaises(ratchet.RatchetSchemaError):
            ratchet.parse_snapshot(bad_rate, "bad_rate")

        bad_bool = _sample_snapshot("skipped")
        bad_bool["zero_c_violations"] = False
        with self.assertRaises(ratchet.RatchetSchemaError):
            ratchet.parse_snapshot(bad_bool, "bad_bool")

    def test_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.json"
            bad = Path(tmp) / "bad.json"
            base.write_text(json.dumps(_sample_snapshot("skipped")), encoding="utf-8")
            bad.write_text("{not json", encoding="utf-8")
            self.assertEqual(ratchet.main(["--baseline", str(base)]), 0)
            self.assertEqual(ratchet.main(["--baseline", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
