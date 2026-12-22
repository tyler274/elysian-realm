"""Unit tests for the cross-vendor Vulkan benchmark runner."""

from __future__ import annotations

import unittest

from run_bench import parse_bench_output, parse_cache_bytes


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


if __name__ == "__main__":
    unittest.main()
