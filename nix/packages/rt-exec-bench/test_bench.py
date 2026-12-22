#!/usr/bin/env python3
"""Unit tests for run_bench.py report validation."""

import unittest

from run_bench import validate_report


class TestRunBench(unittest.TestCase):
    def _sample(self) -> dict:
        return {
            "ticks": 2000,
            "period_us": 1000,
            "bg_threads": 2,
            "rt_core_no_alloc": True,
            "rt_hot_path_heap_allocs": 0,
            "bridge_messages_received": 100,
            "fifo_baseline": {
                "p50_us": 120,
                "p95_us": 520,
                "p99_us": 580,
                "p99_9_us": 650,
                "max_us": 800,
                "mean_us": 250,
                "deadline_misses": 2,
                "priority_inversions": 400,
                "cbs_throttles": 0,
            },
            "elysian_rt_exec": {
                "p50_us": 20,
                "p95_us": 45,
                "p99_us": 80,
                "p99_9_us": 120,
                "max_us": 200,
                "mean_us": 28,
                "deadline_misses": 0,
                "priority_inversions": 400,
                "cbs_throttles": 100,
            },
        }

    def test_valid_report_passes(self) -> None:
        self.assertEqual(validate_report(self._sample()), [])

    def test_rejects_nonzero_alloc_and_bad_percentiles(self) -> None:
        bad = self._sample()
        bad["rt_hot_path_heap_allocs"] = 1
        bad["elysian_rt_exec"]["p99_us"] = 10
        errs = validate_report(bad)
        self.assertTrue(any("heap_allocs" in e for e in errs))
        self.assertTrue(any("monotonic" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
