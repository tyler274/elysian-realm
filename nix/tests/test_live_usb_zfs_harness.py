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


if __name__ == "__main__":
    unittest.main()
