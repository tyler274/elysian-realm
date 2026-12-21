#!/usr/bin/env python3
"""Unit tests for the Stage 4 differential benchmark harness."""

from __future__ import annotations

import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elysian_stage4_bench as bench  # noqa: E402


class Stage4BenchTests(unittest.TestCase):
    def test_offline_report_is_deterministic_and_valid(self) -> None:
        r1 = bench.build_offline_report(28_666)
        r2 = bench.build_offline_report(28_666)
        self.assertEqual(r1, r2)
        self.assertEqual(bench.validate_report(r1), [])
        self.assertEqual(r1["evidence_kind"], "synthetic-offline")
        self.assertTrue(r1["hardware_blocked"])
        self.assertEqual(r1["reason"], "skipped:hardware-required")
        self.assertEqual(
            tuple(r1["mitigation_profiles"]),
            ("strict", "balanced", "performance", "rt-deterministic"),
        )
        self.assertTrue(r1["all_budgets_ok"])

    def test_validate_rejects_dishonest_evidence_flags(self) -> None:
        r = copy.deepcopy(bench.build_offline_report(1))
        r["hardware_blocked"] = False
        errs = bench.validate_report(r)
        self.assertTrue(any("hardware_blocked=true" in e for e in errs))

        live = copy.deepcopy(bench.build_offline_report(1))
        live["evidence_kind"] = "measured-live"
        live["hardware_blocked"] = True
        errs_live = bench.validate_report(live)
        self.assertTrue(any("cannot set hardware_blocked=true" in e for e in errs_live))

    def test_validate_rejects_non_monotone_quantiles(self) -> None:
        r = copy.deepcopy(bench.build_offline_report(1))
        r["rt_latency"]["elysia"]["p50_ns"] = r["rt_latency"]["elysia"]["p99_ns"] + 1
        errs = bench.validate_report(r)
        self.assertTrue(any("not monotone" in e for e in errs))

    def test_validate_rejects_missing_paper(self) -> None:
        r = copy.deepcopy(bench.build_offline_report(1))
        r["papers"] = r["papers"][:-1]
        errs = bench.validate_report(r)
        self.assertTrue(any("papers must equal" in e for e in errs))

    def test_validate_detects_mitigation_budget_breach(self) -> None:
        r = copy.deepcopy(bench.build_offline_report(1))
        row = r["mitigations"][0]
        row["on_ns"] = 1_200
        row["overhead_bps"] = bench._overhead_bps(row["off_ns"], row["on_ns"])
        row["within_budget"] = False
        r["all_budgets_ok"] = False
        self.assertEqual(bench.validate_report(r), [])

        row["within_budget"] = True
        errs = bench.validate_report(r)
        self.assertTrue(any("within_budget mismatch" in e for e in errs))

    def test_validate_rejects_zero_off_ns_mitigation(self) -> None:
        r = copy.deepcopy(bench.build_offline_report(1))
        row = r["mitigations"][0]
        row["off_ns"] = 0
        row["overhead_bps"] = None
        row["within_budget"] = True
        errs = bench.validate_report(r)
        self.assertTrue(any("within_budget mismatch" in e for e in errs))

    def test_forbidden_io_paths_and_symlink_bypass_refused(self) -> None:
        for bad in ("/dev/nvme0n1", "/dev/sda", "/dev/zfs", "/proc/cpuinfo", "/etc/ssh/ssh_config"):
            with self.assertRaises(ValueError):
                bench.assert_safe_io_path(bad)
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "sneaky"
            os.symlink("/proc/version", link)
            with self.assertRaises(ValueError):
                bench.assert_safe_io_path(link)

    def test_markdown_contains_notice_all_papers_and_no_em_dash(self) -> None:
        md = bench.render_markdown(bench.build_offline_report(42))
        self.assertIn("synthetic-offline", md)
        self.assertIn("DAB-638", md)
        self.assertIn("`rt-deterministic`", md)
        self.assertIn("Max WCET", md)
        for p in bench.REQUIRED_PAPERS:
            self.assertIn(p, md)
        self.assertNotIn("\u2014", md)

    def test_cli_exit_codes_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "report.json"
            out_md = Path(td) / "tables.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(bench.main(["plan"]), 0)
            self.assertEqual(json.loads(buf.getvalue())["schema_version"], bench.SCHEMA_VERSION)

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(bench.main(["self-test"]), 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            # Offline run must exit 2 honestly (skipped:hardware-required).
            self.assertEqual(bench.main(["run", "--seed", "28666", "--out", str(out_json)]), 2)

            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(bench.main(["validate", "--report", str(out_json)]), 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            self.assertEqual(
                bench.main(["emit-markdown", "--report", str(out_json), "--out", str(out_md)]), 0
            )
            self.assertIn("Companion Papers Coverage (P1-P8)", out_md.read_text(encoding="utf-8"))

            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(bench.main(["run", "--out", "/proc/version"]), 1)


if __name__ == "__main__":
    unittest.main()
