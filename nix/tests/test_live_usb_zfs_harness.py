#!/usr/bin/env python3
"""Unit tests for `live_usb_zfs_harness.py`."""

from __future__ import annotations

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_usb_zfs_harness as harness  # noqa: E402


class LiveUsbZfsHarnessTests(unittest.TestCase):
    def test_build_headless_qemu_argv_mirror_and_iso(self) -> None:
        argv = harness.build_headless_qemu_argv(
            qemu_bin="qemu-system-x86_64",
            ovmf_code="/tmp/OVMF_CODE.fd",
            ovmf_vars="/tmp/OVMF_VARS.fd",
            disk_paths=["/tmp/r0.img", "/tmp/r1.img"],
            iso_path="/tmp/live.iso",
            accel="tcg",
        )
        self.assertIn("-display", argv)
        self.assertIn("none", argv)
        self.assertIn("-cdrom", argv)
        self.assertIn("/tmp/live.iso", argv)
        self.assertEqual(sum(1 for t in argv if t.startswith("nvme,drive=")), 2)

    def test_build_headless_qemu_argv_requires_disks(self) -> None:
        with self.assertRaises(harness.HarnessError):
            harness.build_headless_qemu_argv(
                qemu_bin="qemu-system-x86_64",
                ovmf_code="/tmp/OVMF_CODE.fd",
                ovmf_vars="/tmp/OVMF_VARS.fd",
                disk_paths=[],
            )

    def test_qemu_mode_fails_closed_without_iso(self) -> None:
        rc = harness.main(["--mode", "qemu"])
        self.assertEqual(rc, 1)

    def test_qemu_mode_allow_skip_reports_skipped_cleanly(self) -> None:
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            rc = harness.main(["--mode", "qemu", "--allow-skip", "--report-out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["checks"][0]["status"], "skipped")

    def test_image_mode_parses_json_skipped_status(self) -> None:
        from unittest import mock

        fake_bin = "fake-elysian-realm"
        fake_proc = mock.Mock(
            returncode=0,
            stdout='{"status": "skipped", "target": "/tmp/x", "detail": "missing"}\n',
            stderr="",
        )
        with (
            mock.patch.object(harness.shutil, "which", return_value=None),
            mock.patch.object(harness, "_run_cmd", return_value=fake_proc),
        ):
            checks = harness.run_image_check(fake_bin)
        by_name = {c["name"]: c["status"] for c in checks}
        self.assertEqual(by_name["gpt_image_partition_check"], "skipped")
        self.assertEqual(by_name["zdb_probe_empty_image"], "pass")

        bad_proc = mock.Mock(
            returncode=0,
            stdout='{"status": "pass", "detail": "not skipped despite word"}\n',
            stderr="",
        )
        with (
            mock.patch.object(harness.shutil, "which", return_value=None),
            mock.patch.object(harness, "_run_cmd", return_value=bad_proc),
        ):
            checks = harness.run_image_check(fake_bin)
        by_name = {c["name"]: c["status"] for c in checks}
        self.assertEqual(by_name["zdb_probe_empty_image"], "fail")


if __name__ == "__main__":
    unittest.main()
