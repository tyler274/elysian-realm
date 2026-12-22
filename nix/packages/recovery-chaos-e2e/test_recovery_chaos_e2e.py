#!/usr/bin/env python3
"""Offline CI-safe unit tests for `recovery_chaos_e2e.py` (`DAB-738`)."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

import recovery_chaos_e2e as chaos


class RecoveryChaosE2eTests(unittest.TestCase):
    def test_plan_and_self_test(self) -> None:
        plan = chaos.build_plan()
        self.assertEqual(plan["schema"], chaos.SCHEMA_VERSION)
        self.assertEqual(tuple(plan["stages"]), chaos.STAGE_NAMES)
        self.assertTrue(plan["safety_invariants"]["forensic_readonly_first"])
        self.assertEqual(chaos.run_self_test()["self_test"], "ok")

    def test_forbidden_paths_and_symlink_escape_rejected(self) -> None:
        for bad in ("/dev/nvme0n1", "/dev/sda", "/dev/zfs", "/boot", "/var/lib/sbctl", "/etc/secureboot"):
            with self.assertRaises(chaos.SafetyError):
                chaos.validate_ephemeral_path(bad)
        with tempfile.TemporaryDirectory(prefix="rc-guard-") as tmp:
            link = Path(tmp) / "link"
            os.symlink("/var/lib/sbctl", link)
            with self.assertRaises(chaos.SafetyError):
                chaos.validate_ephemeral_path(link)

    def test_run_live_fails_closed_on_forbidden_out_dir(self) -> None:
        rep = chaos.run_live(
            out_dir="/boot/evil",
            iso_path="/tmp/none.iso",
            ovmf_code="/tmp/code.fd",
            ovmf_vars="/tmp/vars.fd",
        )
        self.assertEqual(chaos.validate_report(rep), [])
        self.assertEqual(rep["overall"], {"verdict": "fail", "exit_code": 1})
        self.assertEqual(rep["stages"][0]["status"], "fail")

    def test_validator_rejects_bool_counts_and_touched_devices(self) -> None:
        rep = chaos.run_live(
            out_dir="/boot/evil",
            iso_path="/tmp/none.iso",
            ovmf_code="/tmp/code.fd",
            ovmf_vars="/tmp/vars.fd",
        )
        bad1 = dict(rep, host_devices_touched=["/dev/nvme0n1"])
        self.assertTrue(chaos.validate_report(bad1))
        bad2 = dict(rep, counts=dict(rep["counts"], fail=True))
        self.assertTrue(chaos.validate_report(bad2))


if __name__ == "__main__":
    unittest.main()
