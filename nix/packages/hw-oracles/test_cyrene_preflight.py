"""Unit tests for the read-only Cyrene bare-metal pre-flight kit."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import elysian_cyrene_preflight as preflight  # noqa: E402


class TestCyrenePreflight(unittest.TestCase):
    def test_inventory_and_self_test(self) -> None:
        inv = preflight.cmd_self_test()
        self.assertEqual(inv["schema"], "elysian-cyrene-preflight/v1")
        self.assertTrue(inv["ok"])
        self.assertEqual(len(preflight.GATES), 12)

    def test_audit_is_read_only_and_never_reads_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "proc").mkdir()
            (root / "proc/cpuinfo").write_text("model name\t: AMD Ryzen 9 9950X3D\n", encoding="utf-8")
            (root / "proc/cmdline").write_text("amd_pstate=active amd_iommu=on lockdown=integrity\n", encoding="utf-8")
            (root / "sys/class/dmi/id").mkdir(parents=True)
            (root / "sys/class/dmi/id/board_vendor").write_text("ASRock\n", encoding="utf-8")
            (root / "sys/class/dmi/id/board_name").write_text("X870E\n", encoding="utf-8")
            (root / "sys/class/dmi/id/bios_version").write_text("3.20\n", encoding="utf-8")
            # Place a decoy private key that MUST never be read.
            key_dir = root / "var/lib/sbctl/keys/db"
            key_dir.mkdir(parents=True)
            (key_dir / "db.key").write_text("DECOY-SECRET-NEVER-READ\n", encoding="utf-8")
            # Add synthetic efivar with SecureBoot=1.
            efi_dir = root / "sys/firmware/efi/efivars"
            efi_dir.mkdir(parents=True)
            (efi_dir / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x06\x00\x00\x00\x01")
            # Add synthetic PCI devices (NVIDIA + AMD 610M + RTL8126).
            for bdf, vendor, dev, cls in (
                ("0000:01:00.0", "0x10de", "0x2b85", "0x030000"),
                ("0000:0d:00.0", "0x1002", "0x13c0", "0x030000"),
                ("0000:08:00.0", "0x10ec", "0x8126", "0x020000"),
            ):
                d = root / "sys/bus/pci/devices" / bdf
                d.mkdir(parents=True)
                (d / "vendor").write_text(vendor + "\n", encoding="utf-8")
                (d / "device").write_text(dev + "\n", encoding="utf-8")
                (d / "class").write_text(cls + "\n", encoding="utf-8")

            report = preflight.run_audit(root=root, use_sprout_default=False, run_zpool=False)
            self.assertTrue(report["read_only"])
            self.assertEqual(report["mutated_paths"], [])
            self.assertFalse(report["secrets_read"])
            self.assertTrue(report["accounting_ok"])
            self.assertTrue(report["safety_gate_ok"])
            self.assertNotIn("DECOY-SECRET", json.dumps(report))

            bad = preflight.run_audit(root=root, use_sprout_default=True, run_zpool=False)
            self.assertFalse(bad["safety_gate_ok"])
            self.assertEqual(bad["overall"]["verdict"], "fail")

    def test_crash_bundle_manifest_dry_run_and_rejects_symlinks_and_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            pstore = base / "pstore"
            pstore.mkdir()
            (pstore / "dmesg-efi-1").write_text("oops line\n", encoding="utf-8")
            secret = base / "db.key"
            secret.write_text("PRIVATE\n", encoding="utf-8")
            link = pstore / "evil-link"
            link.symlink_to(secret)
            serial = base / "serial.log"
            serial.write_text("serial log\n", encoding="utf-8")

            dry_out = base / "dry"
            dry = preflight.collect_crash_bundle(dry_out, pstore_dir=pstore, serial_file=serial, dry_run=True)
            self.assertFalse(dry_out.exists())
            self.assertEqual(len(dry["files"]), 2)
            self.assertTrue(any(r["reason"] == "symlink-refused" for r in dry["rejected"]))

            out = base / "bundle"
            manifest = preflight.collect_crash_bundle(out, pstore_dir=pstore, serial_file=serial, dmesg_file=secret)
            self.assertTrue((out / "manifest.json").is_file())
            self.assertEqual(len(manifest["files"]), 2)
            self.assertTrue(any(r["reason"] == "forbidden-secret-path" for r in manifest["rejected"]))
            self.assertEqual(len(manifest["files"][0]["sha256"]), 64)

    def test_unreadable_pstore_is_skipped_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            pstore = root / "sys/fs/pstore"
            pstore.mkdir(parents=True)
            real_iterdir = pathlib.Path.iterdir

            def fake_iterdir(self: pathlib.Path):
                if self == pstore:
                    raise PermissionError(13, "Permission denied", str(self))
                return real_iterdir(self)

            with mock.patch.object(pathlib.Path, "iterdir", fake_iterdir):
                report = preflight.run_audit(root=root, use_sprout_default=False, run_zpool=False)
                pstore_row = next(r for r in report["results"] if r["id"] == "pstore-crash-logs")
                self.assertEqual(pstore_row["status"], "skipped:pstore-unreadable")
                self.assertTrue(report["accounting_ok"])

                bundle = preflight.collect_crash_bundle(root / "out", pstore_dir=pstore, dry_run=True)
                self.assertTrue(any(r["reason"] == "unreadable-directory" for r in bundle["rejected"]))


if __name__ == "__main__":
    unittest.main()
