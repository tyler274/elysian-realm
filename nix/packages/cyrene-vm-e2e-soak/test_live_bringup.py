#!/usr/bin/env python3
"""Offline unit tests for `live_bringup.py` (no KVM/QEMU/ISO required)."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import live_bringup as lb  # noqa: E402


class LiveBringupTests(unittest.TestCase):
    def test_qemu_argv_live_and_iso_ejected_reboot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            live_argv = lb.build_cyrene_qemu_argv(
                qemu_bin="qemu-system-x86_64",
                ovmf_code=d / "OVMF_CODE.fd",
                ovmf_vars=d / "OVMF_VARS.fd",
                tpm_sock=d / "swtpm.sock",
                qmp_sock=d / "qmp.sock",
                tgt0=d / "tgt0.raw",
                tgt1=d / "tgt1.raw",
                decoy_agents=d / "decoy.raw",
                iso_path=d / "live.iso",
                seed_squashfs=d / "seed.squashfs",
                enable_iommu=True,
            )
            self.assertIn("-cdrom", live_argv)
            self.assertIn("order=d,menu=off", live_argv)
            self.assertIn("q35,accel=kvm,smm=on,kernel-irqchip=split", live_argv)
            self.assertIn("virtio-gpu-pci", live_argv)
            self.assertIn("qemu-xhci,id=xhci", live_argv)
            self.assertIn("usb-kbd,bus=xhci.0", live_argv)
            self.assertIn("usb-tablet,bus=xhci.0", live_argv)
            self.assertIn("ich9-intel-hda", live_argv)
            self.assertIn("hda-duplex", live_argv)
            self.assertIn("user,id=net0,restrict=on", live_argv)
            self.assertIn("intel-iommu,intremap=on,device-iotlb=on", live_argv)
            self.assertIn(f"nvme,serial={lb.TGT0_SERIAL},drive=nvme0", live_argv)
            self.assertIn(f"nvme,serial={lb.TGT1_SERIAL},drive=nvme1", live_argv)
            self.assertIn(f"nvme,serial={lb.DECOY_SERIAL},drive=nvme2", live_argv)

            reboot_argv = lb.build_cyrene_qemu_argv(
                qemu_bin="qemu-system-x86_64",
                ovmf_code=d / "OVMF_CODE.fd",
                ovmf_vars=d / "OVMF_VARS.fd",
                tpm_sock=d / "swtpm.sock",
                qmp_sock=d / "qmp.sock",
                tgt0=d / "tgt0.raw",
                tgt1=d / "tgt1.raw",
                decoy_agents=d / "decoy.raw",
                iso_path=None,
                seed_squashfs=None,
                enable_iommu=True,
            )
            self.assertNotIn("-cdrom", reboot_argv)
            self.assertNotIn(f"virtio-blk-pci,serial={lb.SEED_SERIAL},drive=seed0", reboot_argv)
            self.assertIn("order=c,menu=off", reboot_argv)

    def test_redact_and_sha256_file(self) -> None:
        self.assertEqual(lb.redact("pw=SECRET_XYZ ok", ["SECRET_XYZ"]), "pw=<REDACTED> ok")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.bin"
            p.write_bytes(b"elysian")
            self.assertEqual(len(lb.sha256_file(p)), 64)
            self.assertEqual(lb.sha256_file(p), lb.sha256_file(p))

    def test_render_markdown_includes_all_cycles(self) -> None:
        summary = {
            "schema": lb.SCHEMA_VERSION,
            "total_cycles": 3,
            "passed_cycles": 3,
            "iommu_enabled": True,
            "decoy_agents_sha256_initial": "abc123",
            "overall": {"verdict": "pass", "exit_code": 0},
            "cycles": [
                {
                    "cycle": i,
                    "status": "pass",
                    "duration_ms": 12345.0,
                    "screenshots": {
                        "live_usb": {"png": f"/tmp/cycle-{i}-liveusb.png"},
                        "installed_boot": {"png": f"/tmp/cycle-{i}-installed.png"},
                    },
                    "phases": {
                        "phase4_guest_hw_probe": {
                            "probe_report": {"counts": {"pass": 9, "total": 9}}
                        },
                        "phase5_anticlobber_and_cleanup": {"anti_clobber_ok": True},
                    },
                }
                for i in (1, 2, 3)
            ],
        }
        md = lb.render_markdown(summary)
        self.assertIn("3/3", md)
        self.assertIn("9/9", md)
        self.assertIn("cycle-3-installed.png", md)


if __name__ == "__main__":
    unittest.main()
