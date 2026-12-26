#!/usr/bin/env python3
"""Schema, consistency, and hygiene checks for M31 multi-ICD benchmarks."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
REPORT_JSON = ROOT / "tests" / "m31-cuda-vulkan-v2-bench.json"
REPORT_MD = ROOT / "docs" / "benchmarks" / "m31-cuda-vulkan-v2-bench.md"


class M31BenchReportTests(unittest.TestCase):
    def test_schema_and_icds(self) -> None:
        data = json.loads(REPORT_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "m31-cuda-vulkan-v2-bench/v1")
        self.assertEqual(data["ticket"], "DAB-1562")
        self.assertEqual(data["core_crate"]["passed"], 35)
        self.assertEqual(data["core_crate"]["failed"], 0)
        lvp = data["icds"]["lavapipe"]
        radv = data["icds"]["radeon_610m_igpu"]
        nv = data["icds"]["nvidia_rtx_4090_passthrough_and_external_suites"]
        self.assertEqual(lvp["status"], "pass")
        self.assertEqual(radv["status"], "pass")
        self.assertEqual(nv["status"], "hardware_blocked")
        self.assertEqual(lvp["passed"], 44)
        self.assertEqual(radv["passed"], 44)
        self.assertEqual(lvp["failed"], 0)
        self.assertEqual(radv["failed"], 0)
        self.assertLess(radv["warm_median_wall_ms"], lvp["warm_median_wall_ms"])
        expected_bps = (lvp["warm_median_wall_ms"] * 10_000) // radv["warm_median_wall_ms"]
        self.assertEqual(data["radeon_vs_lavapipe_warm_speedup_bps"], expected_bps)

    def test_hygiene_and_audit_sections(self) -> None:
        for path in (REPORT_JSON, REPORT_MD):
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", raw)
            self.assertNotIn("\u2013", raw)
            self.assertNotIn("BEGIN ", raw)
            self.assertNotIn("ssh-ed25519", raw)
            self.assertNotIn("/home/", raw)
            self.assertIsNone(re.search(r"S[0-9A-Z]{13,}", raw))
        md = REPORT_MD.read_text(encoding="utf-8")
        self.assertIn("Security-Invariant Preservation Audit", md)
        self.assertIn("hardware_blocked", md)
        self.assertIn("lvp_icd.x86_64.json", md)
        self.assertIn("radeon_icd.x86_64.json", md)


if __name__ == "__main__":
    unittest.main()
