"""Unit tests for vk_hw_accel_oracle.py (DAB-750)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vk_hw_accel_oracle as oracle  # noqa: E402


class TestVkHwAccelOracle(unittest.TestCase):
    def test_self_test_passes(self) -> None:
        res = oracle.run_self_test()
        self.assertEqual(res["self_test"], "ok")

    def test_rejects_missing_result_when_capable(self) -> None:
        ok, errs = oracle.validate_device_report(
            {
                "name": "StubGPU",
                "capabilities": {"coop_matrix_khr": True, "ray_query_khr": True},
            }
        )
        self.assertFalse(ok)
        self.assertEqual(len(errs), 2)

    def test_accepts_honest_unsupported(self) -> None:
        ok, errs = oracle.validate_device_report(
            {
                "name": "OldGPU",
                "capabilities": {"coop_matrix_khr": False, "ray_query_khr": False},
                "coop_matrix_gemm": {"status": "unsupported", "reason": "absent"},
                "ray_query_trace": {"status": "unsupported", "reason": "absent"},
            }
        )
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_plan_schema(self) -> None:
        plan = oracle.build_plan("runner", "spirv-val", ["icd.json"])
        self.assertEqual(plan["schema"], "elysian-vk-hw-accel-oracle/v1")
        self.assertEqual(plan["icds"], ["icd.json"])


if __name__ == "__main__":
    unittest.main()
