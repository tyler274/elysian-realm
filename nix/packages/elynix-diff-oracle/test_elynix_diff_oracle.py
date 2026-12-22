#!/usr/bin/env python3
"""Offline unit tests for the ElyNix black-box differential oracle CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elynix_diff_oracle.py")


class ElyNixDiffOracleTests(unittest.TestCase):
    def test_plan_subcommand(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", SCRIPT, "plan"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["schema"], "elynix-diff-oracle/v1")
        self.assertIn("nar_stream_hash_matches_host_nix", data["checks"])
        self.assertIn("real_store_drv_aterm_roundtrip", data["checks"])


if __name__ == "__main__":
    unittest.main()
