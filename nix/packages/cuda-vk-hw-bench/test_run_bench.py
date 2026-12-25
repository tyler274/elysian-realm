"""Unit tests for the cross-vendor Vulkan benchmark runner."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from run_bench import discover_default_icds, parse_bench_output, parse_cache_bytes


class BenchRunnerTests(unittest.TestCase):
    def test_parse_bench_output_extracts_json(self) -> None:
        stdout = (
            "running 1 test\n"
            'PIPELINE_CACHE path="/tmp/test.bin" bytes=4096\n'
            'BENCH_JSON:{"device":"MockGPU","vendor_id":"0x10de","gemm_256_gflops":123.45}\n'
            "test ok\n"
        )
        parsed = parse_bench_output(stdout)
        self.assertEqual(parsed["device"], "MockGPU")
        self.assertEqual(parsed["vendor_id"], "0x10de")
        self.assertAlmostEqual(parsed["gemm_256_gflops"], 123.45)
        self.assertEqual(parse_cache_bytes(stdout), 4096)

    def test_parse_bench_output_rejects_missing_record(self) -> None:
        with self.assertRaises(ValueError):
            parse_bench_output("running 1 test\ntest ok\n")

    def test_discover_default_icds_honors_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            icd_dir = Path(tmp)
            with mock.patch.dict(
                os.environ,
                {"ELYSIAN_VULKAN_ICD_DIR": str(icd_dir)},
                clear=False,
            ):
                icds = discover_default_icds()
                self.assertEqual(
                    icds,
                    [
                        ("nvidia", "nvidia", str(icd_dir / "nvidia_icd.json")),
                        ("amd", "amd", str(icd_dir / "radeon_icd.x86_64.json")),
                        ("lavapipe", "lavapipe", str(icd_dir / "lvp_icd.x86_64.json")),
                    ],
                )


if __name__ == "__main__":
    unittest.main()
