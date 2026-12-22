#!/usr/bin/env python3
"""Unit tests for app_sandbox_oracle.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app_sandbox_oracle as oracle  # noqa: E402


class AppSandboxOracleTest(unittest.TestCase):
    def test_missing_bwrap_reports_skipped(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            res = oracle.run_bwrap_smoke("nonexistent-bwrap")
        self.assertEqual(res["status"], "skipped")

    def test_live_bwrap_smoke_when_available(self) -> None:
        import shutil

        if shutil.which("bwrap") is None:
            self.skipTest("bwrap not installed in PATH")
        res = oracle.run_bwrap_smoke("bwrap")
        self.assertEqual(res["status"], "pass", msg=res)
        self.assertIn("BWRAP_CONFINEMENT_OK", res["stdout"])


if __name__ == "__main__":
    unittest.main()
