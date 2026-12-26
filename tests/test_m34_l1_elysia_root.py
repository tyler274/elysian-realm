# SPDX-License-Identifier: MIT OR Apache-2.0
"""Validation tests for the Wave 93A PhiLia093 -> Elysia L1 smoke report (DAB-1631)."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

REPORT_PATH = pathlib.Path(__file__).with_name("m34-l1-elysia-root-smoke.json")


class M34L1ElysiaRootSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = REPORT_PATH.read_text(encoding="utf-8")
        cls.data = json.loads(cls.raw)

    def test_schema_and_boot_chain_pass(self) -> None:
        self.assertEqual(self.data["schema"], "elysian-l1-elysia-root-smoke/v1")
        self.assertEqual(self.data["ticket"], "DAB-1631")
        self.assertEqual(self.data["milestone"], "M34")
        self.assertEqual(self.data["track"], "93A")
        self.assertEqual(self.data["boot_chain"], "OVMF+swtpm->PhiLia093->Elysia")
        self.assertEqual(self.data["status"], "pass")
        self.assertEqual(self.data["qemu_rc"], 0)
        self.assertFalse(self.data["timed_out"])
        self.assertTrue(self.data["philia_banner_seen"])
        self.assertTrue(self.data["elysia_banner_seen"])
        self.assertTrue(self.data["svm_banner_seen"])
        self.assertTrue(self.data["elysia_exit_zero"])
        self.assertRegex(self.data["philia_efi_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(self.data["elysia_efi_sha256"], r"^[0-9a-f]{64}$")

    def test_verified_philia_handoff_and_svm_banners(self) -> None:
        joined = "\n".join(self.data["sample_banners"])
        self.assertIn("philia093 handoff table installed", joined)
        self.assertIn("verified philia093 handoff", joined)
        self.assertIn("philia=true", joined)
        self.assertIn("Zen5/AMD SVM online on /dev/kvm", joined)
        self.assertIn("ELYSIA_EXIT=0", joined)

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
        ):
            self.assertIsNone(re.search(pat, self.raw), f"matched forbidden pattern: {pat}")


if __name__ == "__main__":
    unittest.main()
