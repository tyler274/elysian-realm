"""Pure-stdlib unit tests for cuda-vk-oracle parsing and validation."""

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
PASS: runtime_api (cudaLaunchKernel + fatbin wrapper + device props 'llvmpipe')
ALL_CUDA_VK_SMOKE_TESTS_PASSED
"""


class CudaVkOracleTests(unittest.TestCase):
    def test_parse_and_validate_full_pass(self) -> None:
        report = run_oracle.parse_smoke_output(SAMPLE_STDOUT)
        self.assertTrue(report["all_ok"])
        self.assertIn("llvmpipe", report["device"])
        self.assertEqual(run_oracle.validate_oracle_report(report), [])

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
        self.assertTrue(any("shared_reduce" in e for e in errs))
        self.assertTrue(any("fill_2d" in e for e in errs))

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
