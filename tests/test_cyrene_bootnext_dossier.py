#!/usr/bin/env python3
"""Zero-mutation invariant tests for Cyrene BootNext PhiLia093 dossier (DAB-717)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
DOSSIER_PATH = REPO_ROOT / "docs" / "runbooks" / "cyrene-bootnext-philia093-dossier.md"
PREFLIGHT_SCRIPT = (
    REPO_ROOT
    / "nix"
    / "packages"
    / "cyrene-bootnext-preflight"
    / "elysian_cyrene_bootnext_preflight.py"
)
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
SERIAL_RE = re.compile(r"\b(?:nvme-eui|wwn-0x|ata-[A-Za-z0-9]+_[A-Za-z0-9]{6,})\b")


class TestCyreneBootNextDossier(unittest.TestCase):
    def test_dossier_zero_mutation_and_hygiene_invariants(self) -> None:
        self.assertTrue(DOSSIER_PATH.is_file())
        text = DOSSIER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2013", text)
        self.assertNotIn("\t", text)
        self.assertIsNone(UUID_RE.search(text), "unexpected UUID in dossier")
        self.assertIsNone(SERIAL_RE.search(text), "unexpected drive serial/WWN in dossier")

        for required in (
            "elysian.boot.usePhiLia093 = false",
            "\\EFI\\systemd\\systemd-bootx64.efi",
            "nvram_mutated: false",
            "primary_esp_untouched: true",
            "writes_performed: 0",
            "secrets_read: false",
            "serials_emitted: false",
            "skipped:operator-gated",
            "<SECONDARY_BOOT_NUM>",
            "rpool/nixos/root@pre-philia093-bootnext",
            "Deterministic Automatic Rollback Procedure",
        ):
            self.assertIn(required, text, f"missing required clause: {required}")

        # Must never instruct a hardcoded numeric BootNext target.
        self.assertIsNone(re.search(r"--bootnext\s+[0-9A-Fa-f]{4}\b", text))

    def test_preflight_plan_selftest_and_readonly_probe(self) -> None:
        plan_res = subprocess.run(
            [sys.executable, "-W", "error", "-B", str(PREFLIGHT_SCRIPT), "plan"],
            capture_output=True,
            text=True,
            shell=False,
            check=True,
        )
        plan = json.loads(plan_res.stdout)
        self.assertTrue(plan["read_only"])
        self.assertFalse(plan["nvram_mutated"])
        self.assertTrue(plan["primary_esp_untouched"])
        self.assertEqual(plan["planned"], 7)

        st_res = subprocess.run(
            [sys.executable, "-W", "error", "-B", str(PREFLIGHT_SCRIPT), "self-test"],
            capture_output=True,
            text=True,
            shell=False,
            check=True,
        )
        st = json.loads(st_res.stdout)
        self.assertEqual(st["passed"], 7)
        self.assertEqual(st["failed"], 0)
        self.assertEqual(st["writes_performed"], 0)
        self.assertFalse(st["secrets_read"])
        self.assertFalse(st["serials_emitted"])

        with tempfile.TemporaryDirectory(prefix="w92e-probe-") as td:
            out = Path(td) / "probe.json"
            subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error",
                    "-B",
                    str(PREFLIGHT_SCRIPT),
                    "probe-host",
                    "--out",
                    str(out),
                ],
                capture_output=True,
                text=True,
                shell=False,
                check=True,
            )
            probe = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(probe["read_only"])
            self.assertFalse(probe["nvram_mutated"])
            self.assertTrue(probe["primary_esp_untouched"])
            self.assertEqual(probe["writes_performed"], 0)
            self.assertFalse(probe["secrets_read"])
            self.assertFalse(probe["serials_emitted"])
            val_res = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error",
                    "-B",
                    str(PREFLIGHT_SCRIPT),
                    "validate-report",
                    "--report",
                    str(out),
                ],
                capture_output=True,
                text=True,
                shell=False,
                check=True,
            )
            val = json.loads(val_res.stdout)
            self.assertTrue(val["ok"])
            self.assertEqual(val["errors"], [])


if __name__ == "__main__":
    unittest.main()
