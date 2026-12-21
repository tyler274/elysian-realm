"""Unit tests for elysian_cyrene_bootnext_preflight (DAB-638 / Refs #41)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elysian_cyrene_bootnext_preflight as mod


class BootNextPreflightTests(unittest.TestCase):
    def test_self_test_and_validate_report(self) -> None:
        report = mod.run_self_test()
        self.assertTrue(report["accounting_ok"])
        self.assertTrue(report["read_only"])
        self.assertFalse(report["nvram_mutated"])
        self.assertTrue(report["primary_esp_untouched"])
        self.assertEqual(report["writes_performed"], 0)
        self.assertFalse(report["secrets_read"])
        self.assertFalse(report["serials_emitted"])
        self.assertEqual(report["passed"], len(mod.PLAN_STAGES))
        self.assertEqual(report["failed"], 0)
        self.assertEqual(mod.validate_report(report), [])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(report, tf)
            path = tf.name
        try:
            self.assertEqual(mod.main(["validate-report", "--report", path]), 0)
        finally:
            os.unlink(path)

    def test_validate_report_rejects_safety_and_leak_violations(self) -> None:
        self.assertTrue(mod.validate_report([]))
        bad_nvram = mod.run_self_test()
        bad_nvram["nvram_mutated"] = True
        self.assertTrue(mod.validate_report(bad_nvram))

        bad_writes = mod.run_self_test()
        bad_writes["writes_performed"] = False  # bool must not pass as int 0
        self.assertTrue(mod.validate_report(bad_writes))

        bad_stage = mod.run_self_test()
        bad_stage["stages"][0]["name"] = "tampered_stage"
        self.assertTrue(mod.validate_report(bad_stage))

        bad_leak = mod.run_self_test()
        bad_leak["stages"][0]["note"] = "123e4567-e89b-12d3-a456-426614174000"
        self.assertTrue(mod.validate_report(bad_leak))

    def test_protected_targets_and_symlinks_refused(self) -> None:
        for bad in (
            "",
            "relative/esp",
            "/tmp/../boot/efi",
            "/tmp/bad\x00dir",
            "/boot",
            "/boot/EFI/systemd",
            "/efi",
            "/var/lib/sbctl",
            "/etc/secureboot",
            "/dev/nvme0n1",
            "/dev/disk/by-id/example",
            "/dev/zfs",
            "/sys/firmware/efi/efivars",
            "/home/user/nixos/hosts/cyrene/default.nix",
        ):
            with self.assertRaises(mod.SafetyError, msg=bad):
                mod.validate_secondary_target(bad)

        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "sneaky-link"
            os.symlink("/boot", link)
            with self.assertRaises(mod.SafetyError):
                mod.validate_secondary_target(str(link))

    def test_efibootmgr_mutating_flags_refused(self) -> None:
        mod.validate_readonly_efibootmgr_args([])
        mod.validate_readonly_efibootmgr_args(["-v"])
        for bad in (
            ["--bootnext", "0001"],
            ["--bootnext=0001"],
            ["-n", "0001"],
            ["--create"],
            ["--delete-bootnum"],
            ["--bootorder", "0001,0002"],
        ):
            with self.assertRaises(mod.SafetyError, msg=str(bad)):
                mod.validate_readonly_efibootmgr_args(bad)

    def test_rollback_state_machine(self) -> None:
        state = mod._base_state()
        ok = mod.simulate_trial_boot(
            state, secondary_healthy=True, boot_id_advanced=True, sentinel_present=True
        )
        self.assertEqual(ok["active_boot_target"], "secondary-trial-ok")
        self.assertFalse(ok["auto_rollback_triggered"])
        self.assertIsNone(ok["bootnext_after_boot"])

        for s_ok, b_adv, sent in ((False, False, False), (True, False, True), (True, True, False)):
            rb = mod.simulate_trial_boot(
                state, secondary_healthy=s_ok, boot_id_advanced=b_adv, sentinel_present=sent
            )
            self.assertEqual(rb["active_boot_target"], "primary-lanzaboote")
            self.assertTrue(rb["auto_rollback_triggered"])
            self.assertTrue(rb["primary_lanzaboote_intact"])
            self.assertFalse(rb["rpool_mutated"])
            self.assertFalse(rb["nvram_mutated"])

    def test_identifier_leak_detection(self) -> None:
        self.assertTrue(mod.contains_unredacted_identifier("123e4567-e89b-12d3-a456-426614174000"))
        self.assertTrue(mod.contains_unredacted_identifier("eui.0011223344556677"))
        self.assertTrue(mod.contains_unredacted_identifier("nvme-ExampleModel_12345678"))
        self.assertTrue(mod.contains_unredacted_identifier("-----BEGIN PRIVATE KEY-----"))
        self.assertFalse(mod.contains_unredacted_identifier("sudo efibootmgr --bootnext <SECONDARY_BOOT_NUM>"))

    def test_cli_plan_and_probe_host_readonly(self) -> None:
        self.assertEqual(mod.main(["plan"]), 0)
        self.assertEqual(mod.main(["self-test"]), 0)
        payload = mod.probe_host_readonly()
        self.assertEqual(mod.validate_report(payload), [])
        self.assertFalse(payload["nvram_mutated"])
        self.assertFalse(payload["secrets_read"])
        self.assertFalse(payload["serials_emitted"])


if __name__ == "__main__":
    unittest.main()
