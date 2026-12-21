"""Unit tests for elysian_zfs_torture (DAB-678 / Refs #40)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elysian_zfs_torture as mod


class ZfsTortureTests(unittest.TestCase):
    def test_feature_matrices_match_cyrene_ground_truth(self) -> None:
        self.assertEqual(len(mod.AGENTS_FEATURES), 18)
        self.assertEqual(len(mod.RPOOL_FEATURES), 19)
        self.assertNotIn("large_dnode", mod.AGENTS_FEATURES)
        self.assertIn("large_dnode", mod.RPOOL_FEATURES)
        self.assertEqual(set(mod.RPOOL_FEATURES) - set(mod.AGENTS_FEATURES), {"large_dnode"})
        for feat in mod.FOR_WRITE_SENSITIVE_FEATURES:
            self.assertIn(feat, mod.RPOOL_FEATURES)

    def test_full_suite_and_validate_report(self) -> None:
        report = mod.run_suite(seed=1337, enable_openzfs=False)
        self.assertTrue(report["accounting_ok"])
        self.assertEqual(report["total"], 8)
        self.assertEqual(report["passed"], 7)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["overall"], {"verdict": "incomplete", "exit_code": 2})
        self.assertEqual(mod.validate_report(report), [])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(report, tf)
            path = tf.name
        try:
            self.assertEqual(mod.main(["validate", "--report", path]), 0)
        finally:
            os.unlink(path)

    def test_validate_report_fails_closed(self) -> None:
        self.assertTrue(mod.validate_report([]))
        bad = mod.run_suite(seed=1, enable_openzfs=False)
        del bad["overall"]
        self.assertTrue(mod.validate_report(bad))
        bad2 = mod.run_suite(seed=1, enable_openzfs=False)
        bad2["overall"]["exit_code"] = False  # bool must not pass as int
        self.assertTrue(mod.validate_report(bad2))
        bad3 = mod.run_suite(seed=1, enable_openzfs=False)
        bad3["stages"][-1]["skip_reason"] = "skipped:"
        self.assertTrue(mod.validate_report(bad3))

    def test_protected_paths_refused(self) -> None:
        for bad in (
            "",
            "relative/path",
            "/tmp/../etc/passwd",
            "/tmp/bad\x00name",
            "/dev/nvme0n1",
            "/dev/nvme1n1p2",
            "/dev/disk/by-id/nvme-test",
            "/dev/zfs",
            "/var/lib/sbctl/keys",
            "/boot/efi",
            "/etc/secureboot",
        ):
            with self.assertRaises(mod.SafetyError, msg=bad):
                mod.validate_ephemeral_workspace(bad)

    def test_run_refuses_protected_work_dir_cleanly(self) -> None:
        rc = mod.main(["run", "--work-dir", "/dev/nvme0n1"])
        self.assertEqual(rc, 1)

    def test_mirror_split_brain_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.img"
            b = Path(td) / "b.img"
            mod.create_vdev_image(a, mod.RPOOL_PROFILE, txg=55, seed=10)
            mod.create_vdev_image(b, mod.RPOOL_PROFILE, txg=55, seed=99)
            outcome, repaired = mod.verify_and_heal_mirror(
                bytearray(a.read_bytes()), bytearray(b.read_bytes())
            )
            self.assertEqual(outcome, "unrecoverable:split-brain-mirror")
            self.assertEqual(repaired, 0)

    def test_openzfs_hook_honest_skip_without_image_or_flag(self) -> None:
        s1 = mod.stage_openzfs_hook(enable_openzfs=False, openzfs_image=None)
        self.assertEqual(s1["status"], "skip")
        self.assertEqual(s1["skip_reason"], "skipped:not-requested")
        s2 = mod.stage_openzfs_hook(enable_openzfs=True, openzfs_image=None)
        self.assertEqual(s2["status"], "skip")
        self.assertIn(s2["skip_reason"], ("skipped:no-zfs-tools", "skipped:no-openzfs-image"))

    def test_cli_plan_and_self_test_and_out_file(self) -> None:
        self.assertEqual(mod.main(["plan"]), 0)
        self.assertEqual(mod.main(["self-test"]), 0)
        with tempfile.TemporaryDirectory() as td:
            out_path = str(Path(td) / "report.json")
            self.assertEqual(mod.main(["run", "--seed", "77", "--out", out_path]), 2)
            loaded = json.loads(Path(out_path).read_text(encoding="utf-8"))
            self.assertEqual(mod.validate_report(loaded), [])

    def test_protected_openzfs_image_rejected(self) -> None:
        if os.path.exists("/dev/nvme0n1"):
            # Even when --enable-openzfs is set and zdb exists, /dev/nvme0n1 is refused.
            import shutil

            if shutil.which("zdb") and shutil.which("zpool"):
                with self.assertRaises(mod.SafetyError):
                    mod.stage_openzfs_hook(enable_openzfs=True, openzfs_image="/dev/nvme0n1")
        else:
            with self.assertRaises(mod.SafetyError):
                mod.validate_ephemeral_workspace("/dev/nvme0n1")


if __name__ == "__main__":
    unittest.main()
