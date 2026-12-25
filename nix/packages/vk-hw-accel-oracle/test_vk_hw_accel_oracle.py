"""Unit tests for vk_hw_accel_oracle.py (DAB-750)."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_discover_icds_honors_env_without_global_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            icd_dir = Path(tmp)
            for name in ("nvidia_icd.json", "radeon_icd.x86_64.json", "lvp_icd.x86_64.json"):
                (icd_dir / name).write_text("{}", encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {"ELYSIAN_VULKAN_ICD_DIR": str(icd_dir)},
                clear=False,
            ):
                found = oracle.discover_icds()
                names = [Path(p).name for p in found]
                self.assertEqual(
                    names,
                    ["lvp_icd.x86_64.json", "nvidia_icd.json", "radeon_icd.x86_64.json"],
                )


if __name__ == "__main__":
    unittest.main()
