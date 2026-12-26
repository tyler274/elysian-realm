#!/usr/bin/env python3
"""Schema and hygiene validation for tests/l1-zen5-overhead-report.json."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "tests" / "l1-zen5-overhead-report.json"


class L1OverheadReportTests(unittest.TestCase):
    def test_schema_and_metrics_present(self) -> None:
        data = json.loads(REPORT.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["ticket"], "DAB-1581")
        for key in ("instant_now_10k", "stat_cwd_10k", "alloc_touch_4k_2k", "compute_fnv4k_10k"):
            w = data["workloads"][key]
            self.assertIn("l0", w)
            self.assertIn("l1", w)
            self.assertGreater(w["l0"]["p50_ns"], 0)
            self.assertGreater(w["l1"]["p50_ns"], 0)
            self.assertGreaterEqual(w["p50_ratio_bps"], 0)
            self.assertLessEqual(w["p50_ratio_bps"], 1_000_000)

    def test_dab_638_partition_disjoint_and_complete(self) -> None:
        data = json.loads(REPORT.read_text(encoding="utf-8"))
        rec = data["dab_638_reconciliation"]
        lab = set(rec["nested_lab_validated"])
        bm = set(rec["bare_metal_only"])
        self.assertEqual(len(lab), 6)
        self.assertEqual(len(bm), 6)
        self.assertEqual(lab & bm, set())

    def test_no_secrets_serials_or_em_dashes(self) -> None:
        raw = REPORT.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", raw)
        self.assertNotIn("\u2013", raw)
        self.assertNotIn("BEGIN ", raw)
        self.assertNotIn("ssh-ed25519", raw)
        self.assertNotIn("/home/", raw)
        self.assertIsNone(re.search(r"S[0-9A-Z]{13,}", raw))


if __name__ == "__main__":
    unittest.main()
