#!/usr/bin/env python3
"""Unit tests for scripts/bench-4fs-zen5.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "bench-4fs-zen5.py"
SPEC = importlib.util.spec_from_file_location("bench_4fs_zen5", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["bench_4fs_zen5"] = MOD
SPEC.loader.exec_module(MOD)


class Bench4FsTests(unittest.TestCase):
    def test_percentile_and_summary(self) -> None:
        samples = [10.0, 20.0, 30.0, 40.0, 50.0]
        summary = MOD.summarize_samples_ns(samples, payload_bytes=4096)
        self.assertEqual(summary["rounds"], 5)
        self.assertEqual(summary["p50_ns"], 30.0)
        self.assertGreaterEqual(summary["p95_ns"], summary["p50_ns"])
        self.assertEqual(summary["p99_ns"], 49.6)
        self.assertGreater(summary["p50_gb_s"], 0.0)

    def test_percentile_rejects_negative_and_nan(self) -> None:
        with self.assertRaises(ValueError):
            MOD.percentile([-1.0], 50.0)
        with self.assertRaises(ValueError):
            MOD.percentile([float("nan")], 50.0)
        with self.assertRaises(ValueError):
            MOD.percentile([], 50.0)

    def test_validate_baseline_accepts_honest_pending(self) -> None:
        data = {
            "schema_version": 1,
            "host": {"cpu_model": "AMD Ryzen 9 9950X3D", "arch": "x86_64"},
            "benchmarks": [
                {
                    "fs": "elysia-zfs",
                    "benchmark": "fletcher4_native_4k",
                    "status": "measured",
                    "rounds": 31,
                    "p50_ns": 200.0,
                    "p95_ns": 220.0,
                    "p99_ns": 240.0,
                },
                {
                    "fs": "fs-bcachefs",
                    "benchmark": "bcachefs_checksum_and_btree_baseline",
                    "status": "pending_78a",
                    "rounds": 0,
                    "p50_ns": None,
                    "p95_ns": None,
                    "p99_ns": None,
                },
            ],
        }
        self.assertEqual(MOD.validate_baseline(data), [])

    def test_validate_baseline_rejects_fabricated_pending_numbers(self) -> None:
        data = {
            "schema_version": 1,
            "host": {"cpu_model": "test", "arch": "x86_64"},
            "benchmarks": [
                {
                    "fs": "fs-bcachefs",
                    "benchmark": "fake",
                    "status": "pending_78a",
                    "rounds": 0,
                    "p50_ns": 12.0,
                    "p95_ns": None,
                    "p99_ns": None,
                }
            ],
        }
        errs = MOD.validate_baseline(data)
        self.assertTrue(any("must have null p50_ns" in e for e in errs))

    def test_validate_baseline_rejects_bad_ordering_and_duplicates(self) -> None:
        entry = {
            "fs": "fs-xfs",
            "benchmark": "crc32c_4k",
            "status": "measured",
            "rounds": 5,
            "p50_ns": 100.0,
            "p95_ns": 50.0,
            "p99_ns": 200.0,
        }
        data = {
            "schema_version": 1,
            "host": {"cpu_model": "test", "arch": "x86_64"},
            "benchmarks": [entry, dict(entry)],
        }
        errs = MOD.validate_baseline(data)
        self.assertTrue(any("duplicate" in e for e in errs))
        self.assertTrue(any("p50 <= p95 <= p99" in e for e in errs))

    def test_plan_mode_disallows_device_writes(self) -> None:
        plan = MOD.build_plan(11)
        self.assertEqual(plan["device_writes"], "forbidden")
        self.assertEqual(plan["filesystems"], list(MOD.VALID_FILESYSTEMS))
        self.assertEqual(plan["rounds"], 11)
        self.assertTrue(json.dumps(plan))


if __name__ == "__main__":
    unittest.main()
