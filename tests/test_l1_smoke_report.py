# SPDX-License-Identifier: MIT OR Apache-2.0
"""Validation tests for the sanitized Cyrene L1 smoke report (DAB-1575)."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

REPORT_PATH = pathlib.Path(__file__).with_name("l1-smoke-report.json")


class L1SmokeReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = REPORT_PATH.read_text(encoding="utf-8")
        cls.data = json.loads(cls.raw)

    def test_schema_and_metadata(self) -> None:
        self.assertEqual(self.data["schema"], "elysian-l1-smoke-report/v1")
        self.assertEqual(self.data["ticket"], "DAB-1575")
        self.assertEqual(self.data["milestone"], "M32")
        self.assertEqual(self.data["track"], "89A")
        self.assertEqual(self.data["l1_guest"]["arch"], "x86_64")
        self.assertIn("svm", self.data["l1_guest"]["cpu_security_flags"])
        self.assertIn("npt", self.data["l1_guest"]["cpu_security_flags"])

    def test_kvm_nested_and_cache_ro(self) -> None:
        kvm = self.data["checks"]["kvm_nested"]
        self.assertEqual(kvm["status"], "pass")
        self.assertTrue(kvm["dev_kvm_present"])
        self.assertEqual(kvm["kvm_amd_nested_param"], 1)

        ro = self.data["checks"]["cache_ro_enforcement"]
        self.assertEqual(ro["status"], "pass")
        self.assertEqual(ro["mount_path"], "/agents/elysian/cache-ro")
        self.assertEqual(ro["fstype"], "virtiofs")
        self.assertIn("ro", ro["mount_options"])
        self.assertEqual(ro["write_probe_errno"], 30)
        self.assertEqual(ro["write_probe_code"], "EROFS")

    def test_tpm2_reporting_is_honest(self) -> None:
        tpm = self.data["checks"]["tpm2_device_and_quote"]
        self.assertTrue(tpm["dev_tpm0_present"])
        self.assertTrue(tpm["dev_tpmrm0_present"])
        self.assertEqual(tpm["tpm_version_major"], 2)
        self.assertEqual(set(tpm["sysfs_pcr_banks"].keys()), {
            "pcr-sha1",
            "pcr-sha256",
            "pcr-sha384",
            "pcr-sha512",
        })
        for bank in tpm["sysfs_pcr_banks"].values():
            self.assertEqual(bank["total"], 24)
            self.assertGreater(bank["nonzero_count"], 0)
            self.assertEqual(len(bank["nonzero_indices"]), bank["nonzero_count"])
        if tpm["status"] == "env-blocked":
            self.assertFalse(tpm["quote_verified"])
            self.assertIn("[env-blocked]", tpm["reason"])

    def test_nested_l2_elysia_boot_and_svm(self) -> None:
        l2 = self.data["checks"]["nested_l2_elysia_boot"]
        self.assertEqual(l2["status"], "pass")
        self.assertEqual(l2["accel"], "kvm")
        self.assertEqual(l2["exit_code"], 0)
        self.assertEqual(l2["exit_marker"], "ELYSIA_EXIT=0")
        self.assertRegex(l2["efi_sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(l2["tmpfs_cleaned"])

        hvci = l2["l2_hvci_features"]
        for key in ("smep", "smap", "umip", "amd_svm_np", "amd_svm_nrips", "ex_table_selftest"):
            self.assertTrue(hvci[key], key)

        joined = "\n".join(l2["verified_banners"])
        self.assertIn("kvm: Zen5/AMD SVM online on /dev/kvm", joined)
        self.assertIn("SMEP=on SMAP=on UMIP=on", joined)
        self.assertIn("ELYSIA_EXIT=0", joined)

    def test_hygiene_no_secrets_serials_or_em_dashes(self) -> None:
        self.assertNotIn("\u2014", self.raw)
        self.assertNotIn("\u2013", self.raw)
        self.assertNotIn("\t", self.raw)
        forbidden = [
            r"BEGIN [A-Z ]*PRIVATE KEY",
            r"ssh-ed25519\s+AAAA",
            r"/home/",
            r"ghp_[A-Za-z0-9]+",
            r"lin_api_[A-Za-z0-9]+",
        ]
        for pat in forbidden:
            self.assertIsNone(re.search(pat, self.raw), f"matched forbidden pattern: {pat}")


if __name__ == "__main__":
    unittest.main()
