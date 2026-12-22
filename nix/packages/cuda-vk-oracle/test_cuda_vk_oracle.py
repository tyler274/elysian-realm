"""Pure-stdlib unit tests for cuda-vk-oracle parsing and spirv-val gating."""

from __future__ import annotations

import unittest

import run_oracle


SAMPLE_STDOUT = """\
DEVICE: llvmpipe (LLVM 21.1.8, 256 bits) (cuda_ver=12040 cc=8.0 warp=32 mem=61879 MiB)
PASS: vector_add (N=256, elapsed=3.962 ms)
PASS: vector_add_offset (base+256B, N=64)
PASS: saxpy (FMA, N=256)
PASS: int32_atomic_sum (sum=-128)
PASS: shared_reduce (sum=2080)
PASS: fill_2d (2D grid 16x8)
PASS: sgemm_tiled (16x16, max_err=0.00e+00)
PASS: prefix_scan (N=64, final=396)
PASS: atomic_histogram (N=256, bins=16)
PASS: runtime_api (cudaLaunchKernel + fatbin wrapper + device props 'llvmpipe')
ALL_CUDA_VK_SMOKE_TESTS_PASSED
"""


class CudaVkOracleTests(unittest.TestCase):
    def test_parse_and_validate_full_pass(self) -> None:
        report = run_oracle.parse_smoke_output(SAMPLE_STDOUT)
        report["spirv_val"] = {
            "tool": "/usr/bin/spirv-val",
            "target_env": "vulkan1.3",
            "count": 9,
            "passed": 9,
            "failed": 0,
            "skipped": False,
            "ok": True,
            "failures": [],
        }
        self.assertTrue(report["all_ok"])
        self.assertIn("llvmpipe", report["device"])
        self.assertEqual(
            run_oracle.validate_oracle_report(report, require_spirv_val=True), []
        )

    def test_validate_rejects_missing_or_failed_kernel(self) -> None:
        report = {
            "schema": "elysian-cuda-vk-oracle/v1",
            "all_ok": True,
            "kernels": {
                "vector_add": {"ok": True},
                "saxpy": {"ok": False},
            },
        }
        errs = run_oracle.validate_oracle_report(report)
        self.assertTrue(any("saxpy" in e for e in errs))
        self.assertTrue(any("sgemm_tiled" in e for e in errs))
        self.assertTrue(any("prefix_scan" in e for e in errs))
        self.assertTrue(any("atomic_histogram" in e for e in errs))

    def test_validate_rejects_spirv_val_failure_or_skip(self) -> None:
        report = run_oracle.parse_smoke_output(SAMPLE_STDOUT)
        report["spirv_val"] = {
            "tool": None,
            "count": 0,
            "passed": 0,
            "failed": 0,
            "skipped": True,
            "ok": True,
            "failures": [],
        }
        self.assertTrue(
            run_oracle.validate_oracle_report(report, require_spirv_val=True)
        )
        report["spirv_val"] = {
            "tool": "/usr/bin/spirv-val",
            "count": 9,
            "passed": 8,
            "failed": 1,
            "skipped": False,
            "ok": False,
            "failures": [{"module": "bad.spv", "error": "unterminated block"}],
        }
        errs = run_oracle.validate_oracle_report(report, require_spirv_val=True)
        self.assertTrue(any("spirv_val" in e for e in errs))

    def test_validate_rejects_bad_schema_and_bool_int(self) -> None:
        report = {"schema": "wrong/v0", "all_ok": 1, "kernels": {}}
        errs = run_oracle.validate_oracle_report(report)
        self.assertTrue(any("schema" in e for e in errs))
        self.assertTrue(any("all_ok" in e for e in errs))

    def test_parse_rejects_missing_final_marker(self) -> None:
        truncated = "\n".join(SAMPLE_STDOUT.splitlines()[:-1])
        report = run_oracle.parse_smoke_output(truncated)
        self.assertFalse(report["all_ok"])


if __name__ == "__main__":
    unittest.main()
