#!/usr/bin/env python3
"""Unit tests for scripts/compare-4fs-zen5.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "compare-4fs-zen5.py"
SPEC = importlib.util.spec_from_file_location("compare_4fs_zen5", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["compare_4fs_zen5"] = MOD
SPEC.loader.exec_module(MOD)


def _sample_report(p50: float, extra: list[dict] | None = None) -> dict:
    benches = [
        {
            "fs": "fs-xfs",
            "benchmark": "crc32c_4k",
            "status": "measured",
            "rounds": 31,
            "p50_ns": p50,
            "p95_ns": p50 + 10.0,
            "p99_ns": p50 + 20.0,
            "payload_bytes": 4096,
            "p50_gb_s": round(4096 / p50, 3),
        }
    ]
    if extra:
        benches.extend(extra)
    return {
        "schema_version": 1,
        "host": {"cpu_model": "AMD Ryzen 9 9950X3D", "arch": "x86_64"},
        "benchmarks": benches,
    }


class Compare4FsTests(unittest.TestCase):
    def test_speedup_and_regression_detection(self) -> None:
        base = _sample_report(6000.0)
        fast = _sample_report(2400.0)
        report, regs = MOD.compare_reports(base, fast, max_regression_pct=5.0)
        self.assertEqual(regs, [])
        self.assertEqual(report["compared_count"], 1)
        row = report["deltas"][0]
        self.assertEqual(row["speedup_x"], 2.5)
        self.assertEqual(row["delta_pct"], -60.0)
        self.assertEqual(MOD.validate_delta_report(report), [])

        slow = _sample_report(6600.0)
        _, regs_slow = MOD.compare_reports(base, slow, max_regression_pct=5.0)
        self.assertEqual(len(regs_slow), 1)
        self.assertIn("regressed +10.00%", regs_slow[0])

    def test_pending_entries_preserved_with_null_deltas(self) -> None:
        pending = {
            "fs": "fs-bcachefs",
            "benchmark": "bcachefs_checksum_and_btree_baseline",
            "status": "pending_78a",
            "rounds": 0,
            "p50_ns": None,
            "p95_ns": None,
            "p99_ns": None,
        }
        report, regs = MOD.compare_reports(_sample_report(1000.0, [pending]), _sample_report(900.0, [pending]))
        self.assertEqual(regs, [])
        self.assertEqual(report["compared_count"], 1)
        bch = [r for r in report["deltas"] if r["fs"] == "fs-bcachefs"][0]
        self.assertEqual(bch["status"], "pending_78a")
        self.assertIsNone(bch["speedup_x"])
        self.assertIsNone(bch["delta_pct"])
        self.assertEqual(MOD.validate_delta_report(report), [])

    def test_validate_delta_rejects_fabricated_non_compared_and_bad_count(self) -> None:
        bad = {
            "schema_version": 1,
            "compared_count": 1,
            "deltas": [
                {
                    "fs": "fs-bcachefs",
                    "benchmark": "fake",
                    "status": "pending_78a",
                    "speedup_x": 1.5,
                    "delta_pct": -10.0,
                }
            ],
        }
        errs = MOD.validate_delta_report(bad)
        self.assertTrue(any("null speedup_x" in e for e in errs))
        self.assertTrue(any("compared_count mismatch" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
