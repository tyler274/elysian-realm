#!/usr/bin/env python3
"""Unit tests for `philia_rebuild_oracle.py` (offline, KVM-free, CI-safe)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import philia_rebuild_oracle as oracle


def _write_minimal_pe32_plus(path: Path, machine: int = 0x8664) -> Path:
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, machine)
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    path.write_bytes(bytes(buf))
    return path


class PhiliaRebuildOracleTests(unittest.TestCase):
    def test_plan_and_self_test_pass(self) -> None:
        plan = oracle.build_plan()
        self.assertEqual(plan["schema"], oracle.SCHEMA_VERSION)
        self.assertEqual(tuple(plan["stages"]), oracle.STAGE_NAMES)
        self.assertFalse(plan["safety_invariants"]["host_pki_touched"])
        self.assertEqual(oracle.run_self_test()["self_test"], "ok")

    def test_forbidden_paths_and_symlink_escape_refused(self) -> None:
        for bad in (
            "/boot",
            "/boot/loader",
            "/efi",
            "/var/lib/sbctl",
            "/etc/secureboot",
            "/dev/nvme0n1",
            "/dev/sdb",
            "/dev/zfs",
            "/run/secrets/foo",
        ):
            with self.assertRaises(oracle.SafetyError):
                oracle.validate_ephemeral_path(bad)

        with tempfile.TemporaryDirectory(prefix="philia-guard-") as tmp:
            link = Path(tmp) / "escape"
            os.symlink("/var/lib/sbctl", link)
            with self.assertRaises(oracle.SafetyError):
                oracle.validate_ephemeral_path(link)

    def test_pe32_plus_validator_accepts_x64_arm64_and_rejects_bad(self) -> None:
        with tempfile.TemporaryDirectory(prefix="philia-pe-") as tmp:
            x64 = _write_minimal_pe32_plus(Path(tmp) / "x64.efi", 0x8664)
            self.assertEqual(oracle.validate_pe32_plus_efi(x64)["arch"], "x86_64")

            aa64 = _write_minimal_pe32_plus(Path(tmp) / "aa64.efi", 0xAA64)
            self.assertEqual(oracle.validate_pe32_plus_efi(aa64)["arch"], "aarch64")

            bad = Path(tmp) / "not-efi.bin"
            bad.write_bytes(b"ELF\x00" * 32)
            with self.assertRaises(oracle.OracleError):
                oracle.validate_pe32_plus_efi(bad)

    def test_manifest_disables_host_nvram_and_registers_elysia_and_rescue(self) -> None:
        manifest = oracle.build_rebuild_manifest(
            {"menu_style": "graphical", "menu_theme": "elysia-crystalline", "configuration_limit": 20},
            linux_uki=Path("/tmp/linux.efi"),
            rescue_efi=Path("/tmp/rescue.efi"),
            elysia_efi=Path("/tmp/elysia.efi"),
        )
        self.assertFalse(manifest["auto_generate_keys"])
        self.assertFalse(manifest["auto_enroll_keys"])
        self.assertFalse(manifest["can_touch_efi_variables"])
        self.assertEqual(manifest["menu_style"], "graphical")
        self.assertTrue(manifest["boot_counting"]["enable"])
        self.assertEqual(manifest["boot_counting"]["tries"], 3)
        self.assertTrue(manifest["tpm2"]["stable_pcr5"])
        ids = {p["id"] for p in manifest["extra_profiles"]}
        self.assertEqual(ids, {"elysia", "rescue"})

    def test_missing_efi_skips_honestly_and_require_live_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="philia-run-") as tmp:
            static_p = Path(tmp) / "static.json"
            static_p.write_text(json.dumps({"menu_style": "graphical"}), encoding="utf-8")

            skipped = oracle.run_oracle(out_dir=str(Path(tmp) / "o1"), static_json=str(static_p))
            self.assertEqual(oracle.validate_report(skipped), [])
            self.assertEqual(skipped["overall"], {"verdict": "incomplete", "exit_code": 2})
            self.assertEqual(skipped["stages"][1]["detail"], "skipped:missing-efi-artifact (philia_efi)")

            failed = oracle.run_oracle(
                out_dir=str(Path(tmp) / "o2"),
                static_json=str(static_p),
                require_live=True,
            )
            self.assertEqual(oracle.validate_report(failed), [])
            self.assertEqual(failed["overall"], {"verdict": "fail", "exit_code": 1})

            bad_path = oracle.run_oracle(
                out_dir=str(Path(tmp) / "o3"),
                static_json=str(static_p),
                philia_efi="/boot/EFI/BOOT/BOOTX64.EFI",
            )
            self.assertEqual(oracle.validate_report(bad_path), [])
            self.assertEqual(bad_path["overall"], {"verdict": "fail", "exit_code": 1})
            self.assertEqual(bad_path["stages"][1]["status"], "fail")

    def test_serial_checkers_and_report_validator_reject_tampering(self) -> None:
        ok, _ = oracle.check_negative_tamper_serial("BdsDxe: failed to load Boot0001: Access Denied")
        self.assertTrue(ok)
        ok2, _ = oracle.check_negative_tamper_serial(
            "security posture: secure_boot=user (enforcing), shim=absent"
        )
        self.assertFalse(ok2)

        pos_ok, missing = oracle.check_positive_enforcing_serial(
            "security posture: secure_boot=user (enforcing), shim=absent, tpm2_pcr_banks=0x00000002\n"
            "TCG2_EVENT pcr=5 alg=sha256 digest=abcd desc=sprout: configuration file\n"
        )
        self.assertTrue(pos_ok, f"unexpected missing: {missing}")

        pos_real_ok, missing_real = oracle.check_positive_enforcing_serial(
            "security posture: secure_boot=user (enforcing), shim=absent, tpm2_pcr_banks=0x0000000f\n"
            "philia093 handoff table installed: guid=a393b963-0957-4bc2-a214-a0fd4489ebad\n"
            "[elysia-uefi] ExitBootServices OK (24 E820 regions)\n"
        )
        self.assertTrue(pos_real_ok, f"unexpected missing: {missing_real}")

        pos_bad_ok, missing_bad = oracle.check_positive_enforcing_serial(
            "security posture: secure_boot=user (enforcing), shim=absent, tpm2_pcr_banks=0x0000000f\n"
        )
        self.assertFalse(pos_bad_ok)
        self.assertTrue(missing_bad)

        with tempfile.TemporaryDirectory(prefix="philia-val-") as tmp:
            static_p = Path(tmp) / "static.json"
            static_p.write_text("{}", encoding="utf-8")
            rep = oracle.run_oracle(out_dir=str(Path(tmp) / "out"), static_json=str(static_p))
            bad = dict(rep)
            bad["counts"] = dict(rep["counts"], skip=True)
            self.assertTrue(oracle.validate_report(bad))
            bad2 = dict(rep)
            bad2["host_pki_touched"] = True
            self.assertTrue(oracle.validate_report(bad2))


if __name__ == "__main__":
    unittest.main()
