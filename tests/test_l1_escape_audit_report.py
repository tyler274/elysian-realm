# SPDX-License-Identifier: MIT OR Apache-2.0
"""Validation tests for the sanitized M32 L1 escape audit report (DAB-1580)."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

REPORT_PATH = pathlib.Path(__file__).with_name("l1-escape-audit-report.json")


class L1EscapeAuditReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = REPORT_PATH.read_text(encoding="utf-8")
        cls.data = json.loads(cls.raw)

    def test_schema_and_virtiofs_ro_probes(self) -> None:
        self.assertEqual(self.data["schema"], "elysian-l1-escape-audit-report/v1")
        self.assertEqual(self.data["ticket"], "DAB-1580")
        self.assertEqual(self.data["audit_umbrella"], "DAB-1213")
        vfs = self.data["virtiofs_ro_cas"]
        self.assertEqual(vfs["status"], "pass")
        self.assertEqual(vfs["mount_path"], "/agents/elysian/cache-ro")
        self.assertIn("ro", vfs["mount_options"])
        self.assertIn("nosuid", vfs["mount_options"])
        self.assertIn("nodev", vfs["mount_options"])
        self.assertGreaterEqual(len(vfs["probes"]), 10)
        for p in vfs["probes"]:
            self.assertTrue(p["rejected"], f"probe not rejected: {p}")
            self.assertNotEqual(p["errno"], 0)
        self.assertEqual(vfs["symlink_scan_escaped"], 0)

    def test_denylist_and_isolation(self) -> None:
        pci = self.data["pci_and_host_denylist"]
        self.assertEqual(pci["status"], "pass")
        present = {x.lower() for x in pci["l1_pci_vendor_device_ids"]}
        for denied in ("0x144d:0xa80a", "0x144d:0xa80c", "0x10de:0x2684"):
            self.assertNotIn(denied, present)
        self.assertFalse(pci["host_rpool_visible"])
        self.assertFalse(pci["host_sd_visible"])

        sshd = self.data["l1_sshd_flags"]
        self.assertTrue(sshd["host_slirp_loopback_only"])
        self.assertEqual(sshd["password_authentication"], "no")
        self.assertEqual(sshd["kbd_interactive_authentication"], "no")

    def test_hygiene_no_secrets_serials_or_em_dashes(self) -> None:
        self.assertNotIn("\u2014", self.raw)
        self.assertNotIn("\u2013", self.raw)
        self.assertNotIn("\t", self.raw)
        for pat in (
            r"BEGIN [A-Z ]*PRIVATE KEY",
            r"ssh-ed25519\s+AAAA",
            r"/home/",
            r"ghp_[A-Za-z0-9]+",
            r"lin_api_[A-Za-z0-9]+",
            r"nvme-eui",
        ):
            self.assertIsNone(re.search(pat, self.raw), f"matched forbidden pattern: {pat}")


if __name__ == "__main__":
    unittest.main()
