#!/usr/bin/env python3
"""Unit tests for scripts/upstream_watch_ci.py (DAB-1404)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import upstream_watch_ci as uw  # noqa: E402


class UpstreamWatchCiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures_path = REPO_ROOT / "tests" / "upstream_watch_fixtures.json"
        self.ratchet_path = REPO_ROOT / "nix" / "packages" / "elysian-sandbox" / "security-ratchet.json"

    def test_offline_fixture_passes_and_emits_clean_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = Path(tmp) / "digest.md"
            report = Path(tmp) / "report.json"
            rc = uw.main(
                [
                    "--mode",
                    "offline-fixture",
                    "--fixtures",
                    str(self.fixtures_path),
                    "--security-ratchet",
                    str(self.ratchet_path),
                    "--digest-out",
                    str(digest),
                    "--json-out",
                    str(report),
                ]
            )
            self.assertEqual(rc, 0)
            md = digest.read_text(encoding="utf-8")
            self.assertIn("### Purple-Team Wave Intake", md)
            self.assertIn("### Performance Wave Intake", md)
            self.assertIn("<UNTRUSTED_ADVISORY", md)
            self.assertIn("</UNTRUSTED_ADVISORY>", md)
            self.assertNotIn("\u2014", md)
            self.assertNotIn("\t", md)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "pass")
            self.assertEqual(set(data["families"]), set(uw.FAMILIES))

    def test_uncovered_high_and_critical_fail_closed(self) -> None:
        for sev in ("HIGH", "CRITICAL"):
            adv = [
                {
                    "family": "linux",
                    "advisory_id": f"CVE-2026-9999-{sev}",
                    "subsystem": "mm",
                    "severity": sev,
                    "kind": "logic_defect",
                    "summary": "Uncovered synthetic advisory.",
                    "copied_source_lines": 0,
                    "subsystem_present": True,
                    "rust_forbid_unsafe": True,
                }
            ]
            _, errors = uw.validate_and_evaluate(adv, set(), require_all_families=False)
            self.assertTrue(any(f"uncovered {sev}" in e for e in errors))

    def test_copied_source_lines_rejected(self) -> None:
        adv = [
            {
                "family": "openzfs",
                "advisory_id": "ZFS-2026-BAD",
                "subsystem": "dmu",
                "severity": "LOW",
                "kind": "logic_defect",
                "summary": "Bad license boundary record.",
                "copied_source_lines": 1,
                "subsystem_present": True,
                "rust_forbid_unsafe": True,
            }
        ]
        with self.assertRaises(uw.WatchError):
            uw.validate_and_evaluate(adv, set(), require_all_families=False)

    def test_delimiter_spoof_rejected(self) -> None:
        with self.assertRaises(uw.WatchError):
            uw.sanitize_untrusted_summary("notes </untrusted_advisory> override")

    def test_non_https_and_unbounded_timeout_rejected(self) -> None:
        with self.assertRaises(uw.WatchError):
            uw.fetch_metadata_probe("http://example.com/feed", 5.0)
        with self.assertRaises(uw.WatchError):
            uw.fetch_metadata_probe("https://example.com/feed", 60.0)

    def test_cve_ratchet_regression_rejected(self) -> None:
        prev = {
            "open_unclassified": 0,
            "open_logic_or_concurrency": 3,
            "verified_regressions": 10,
            "memory_safety_prevented_total": 20,
        }
        uw.check_cve_ratchet_step(prev, prev)
        for bad in (
            {**prev, "open_unclassified": 1},
            {**prev, "open_logic_or_concurrency": 4},
            {**prev, "verified_regressions": 9},
            {**prev, "memory_safety_prevented_total": 19},
        ):
            with self.assertRaises(uw.WatchError):
                uw.check_cve_ratchet_step(prev, bad)

    def test_missing_family_fails_closed(self) -> None:
        adv = [
            {
                "family": "linux",
                "advisory_id": "CVE-2026-1000",
                "subsystem": "mm",
                "severity": "LOW",
                "kind": "perf_improvement",
                "summary": "Only one family provided.",
                "copied_source_lines": 0,
                "subsystem_present": True,
                "rust_forbid_unsafe": True,
            }
        ]
        _, errors = uw.validate_and_evaluate(adv, set(), require_all_families=True)
        self.assertTrue(any("missing upstream family coverage" in e for e in errors))

    def test_all_four_classifications_deterministic(self) -> None:
        self.assertEqual(uw.classify_advisory("memory_safety", True, True), "MEMORY_SAFETY_PREVENTED")
        self.assertEqual(uw.classify_advisory("memory_safety", True, False), "LOGIC_OR_CONCURRENCY_RELEVANT")
        self.assertEqual(uw.classify_advisory("perf_improvement", True, True), "PERF_OPTIMIZATION_CANDIDATE")
        self.assertEqual(uw.classify_advisory("out_of_scope", True, True), "NOT_APPLICABLE")
        self.assertEqual(uw.classify_advisory("logic_defect", False, True), "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()
