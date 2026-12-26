#!/usr/bin/env python3
"""Unit tests for bcachefs_oracle.py (DAB-1386)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bcachefs_oracle as oracle  # noqa: E402

SAMPLE_SHOW_SUPER = """\
External UUID:          11111111-2222-3333-4444-555555555555
Internal UUID:          aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
Label:                  elyos-test
Version:                1.31: inode_has_child_snapshots
Block size:             4.00 KiB
Btree node size:        256 KiB
Bucket size:            256 KiB
"""


class BcachefsOracleTest(unittest.TestCase):
    def test_license_boundary_enforces_gpl_isolation(self) -> None:
        boundary = oracle.default_license_boundary()
        oracle.validate_license_boundary(boundary)

        bad_reuse = dict(boundary, kernel_crate_reuse="allowed")
        with self.assertRaises(oracle.OracleError):
            oracle.validate_license_boundary(bad_reuse)

        bad_kernel_lic = dict(boundary, allowed_kernel_licenses=["MIT", "GPL-2.0-only"])
        with self.assertRaises(oracle.OracleError):
            oracle.validate_license_boundary(bad_kernel_lic)

        bad_lic = dict(boundary, license="MIT")
        with self.assertRaises(oracle.OracleError):
            oracle.validate_license_boundary(bad_lic)

    def test_input_validation_rejects_unsafe_tokens(self) -> None:
        for bad in ("", "-force", "bad label", "a/b", "x" * 33, "a;rm"):
            with self.assertRaises(oracle.OracleError):
                oracle.validate_label(bad)
        for bad_size in (0, 15, oracle.MAX_IMAGE_MIB + 1):
            with self.assertRaises(oracle.OracleError):
                oracle.validate_image_size_mib(bad_size)
        with self.assertRaises(oracle.OracleError):
            oracle.build_command_plan(
                bcachefs_bin="-bad",
                image_path="/tmp/a.img",
                mountpoint="/tmp/mnt",
                label="elyos-test",
            )
        with self.assertRaises(oracle.OracleError):
            oracle.build_command_plan(
                bcachefs_bin="bcachefs",
                image_path="/tmp/a.img",
                mountpoint="/tmp/mnt",
                label="elyos-test",
                block_size=3000,
            )

    def test_parse_show_super_and_consistency(self) -> None:
        parsed = oracle.parse_show_super(SAMPLE_SHOW_SUPER)
        self.assertEqual(parsed["external uuid"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(parsed["label"], "elyos-test")
        self.assertEqual(parsed["block size"], "4.00 KiB")
        self.assertEqual(oracle.check_superblock_consistency(parsed, expected_label="elyos-test"), [])

        mismatch = oracle.check_superblock_consistency(parsed, expected_label="other-label")
        self.assertEqual(len(mismatch), 1)
        self.assertIn("label mismatch", mismatch[0])

        incomplete = oracle.check_superblock_consistency({"label": "elyos-test"})
        self.assertGreaterEqual(len(incomplete), 4)

    def test_fsck_and_link_audit_classifiers(self) -> None:
        self.assertEqual(oracle.classify_fsck_result(0, "clean", "")["status"], "clean")
        self.assertEqual(oracle.classify_fsck_result(0, "error fixed", "")["status"], "warning")
        self.assertEqual(oracle.classify_fsck_result(4, "", "corrupt btree")["status"], "failed")

        self.assertEqual(oracle.classify_elf_comment(None), "invalid")
        self.assertEqual(oracle.classify_elf_comment(b"GCC: (GNU) 14.2.0\x00"), "non_elyld")
        self.assertEqual(
            oracle.classify_elf_comment(b"GCC: 14.2.0\x00Linker: ElyLD 1.1.3\x00"),
            "elyld",
        )

    def test_plan_mode_and_skip_without_binary(self) -> None:
        plan_report = oracle.run_oracle(
            mode="plan",
            bcachefs_bin="bcachefs",
            label="elyos-test",
            size_mib=64,
            allow_skip=True,
            license_boundary=oracle.default_license_boundary(),
            which_fn=lambda _: None,
            fuse_present=False,
        )
        self.assertEqual(plan_report["schema"], oracle.SCHEMA)
        self.assertEqual(plan_report["status"], "planned")
        self.assertEqual(plan_report["plan"]["fsck_check"][1:3], ["fsck", "-n"])

        skipped = oracle.run_oracle(
            mode="live",
            bcachefs_bin="/nonexistent/bcachefs",
            label="elyos-test",
            size_mib=64,
            allow_skip=True,
            license_boundary=oracle.default_license_boundary(),
            which_fn=lambda _: None,
            fuse_present=False,
        )
        self.assertEqual(skipped["status"], "skipped")

        with self.assertRaises(oracle.OracleError):
            oracle.run_oracle(
                mode="live",
                bcachefs_bin="/nonexistent/bcachefs",
                label="elyos-test",
                size_mib=64,
                allow_skip=False,
                license_boundary=oracle.default_license_boundary(),
                which_fn=lambda _: None,
                fuse_present=False,
            )

    def test_live_mode_with_stub_runner(self) -> None:
        calls: list[list[str]] = []

        def stub_run(argv: list[str] | tuple[str, ...], _timeout: int) -> subprocess.CompletedProcess[str]:
            cmd = list(argv)
            calls.append(cmd)
            if cmd[1] == "show-super":
                return subprocess.CompletedProcess(cmd, 0, stdout=SAMPLE_SHOW_SUPER, stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        report = oracle.run_oracle(
            mode="live",
            bcachefs_bin="bcachefs",
            label="elyos-test",
            size_mib=64,
            allow_skip=False,
            license_boundary=oracle.default_license_boundary(),
            runner=stub_run,
            which_fn=lambda _: "/usr/bin/bcachefs",
            fuse_present=False,
        )
        self.assertEqual(report["status"], "ok")
        self.assertEqual([c[1] for c in calls], ["format", "show-super", "fsck"])
        self.assertEqual(report["steps"]["fusemount"]["status"], "skipped_no_dev_fuse")

    def test_cli_report_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            rc = oracle.main(["--mode", "plan", "--label", "ci-plan", "--report-out", str(out_path)])
            self.assertEqual(rc, 0)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "planned")
            self.assertEqual(data["license_boundary"]["license"], "GPL-2.0-only")


if __name__ == "__main__":
    unittest.main()
