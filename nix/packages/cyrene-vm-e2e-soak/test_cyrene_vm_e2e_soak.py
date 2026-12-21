#!/usr/bin/env python3
"""Unit and CLI tests for `elysian_cyrene_vm_e2e_soak.py`."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import elysian_cyrene_vm_e2e_soak as soak  # noqa: E402


class CyreneVmE2eSoakTests(unittest.TestCase):
    def test_plan_has_exact_stages_and_safety_invariants(self) -> None:
        plan = soak.build_plan(cycles=4)
        self.assertEqual(plan["schema"], soak.SCHEMA_VERSION)
        self.assertEqual(plan["cycles"], 4)
        self.assertEqual(tuple(plan["stages"]), soak.PLAN_STAGES)
        self.assertTrue(plan["safety_invariants"]["read_only_host"])
        self.assertFalse(plan["safety_invariants"]["secrets_read"])
        self.assertEqual(plan["safety_invariants"]["host_devices_touched"], [])

    def test_forbidden_paths_and_symlink_escapes_rejected(self) -> None:
        home = os.path.expanduser("~")
        forbidden = [
            "/dev/nvme0n1",
            "/dev/nvme0n1p1",
            "/dev/sda",
            "/dev/zd0",
            "/dev/disk/by-id/foo",
            "/dev/zfs",
            "/var/lib/sbctl/keys/PK/PK.key",
            "/etc/shadow",
            "/sys/kernel",
            "/proc/1/mem",
            os.path.join(home, ".ssh", "id_ed25519"),
            os.path.join(home, ".cargo", "credentials.toml"),
            os.path.join(home, "code", "nixos", "hosts", "cyrene", "default.nix"),
            os.path.join(home, "code", "elysian-realm", "src", "lib.rs"),
        ]
        for path in forbidden:
            with self.assertRaises(soak.SafetyError, msg=path):
                soak.validate_ephemeral_path(path, label="bad")

        with tempfile.TemporaryDirectory() as td:
            link = os.path.join(td, "escape")
            os.symlink("/var/lib/sbctl/keys/db/db.key", link)
            with self.assertRaises(soak.SafetyError):
                soak.validate_ephemeral_path(link, label="escape")

            # NUL byte rejected.
            with self.assertRaises(soak.SafetyError):
                soak.validate_ephemeral_path(os.path.join(td, "bad\x00name"))

    def test_resource_bounds_reject_bool_and_out_of_range(self) -> None:
        for cycles, mem, vcpus in [
            (True, 4096, 4),
            (0, 4096, 4),
            (101, 4096, 4),
            (2, 256, 4),
            (2, 4096, 0),
            (2, 4096, 128),
        ]:
            with self.assertRaises(soak.SafetyError):
                soak.validate_vm_resources(cycles, mem, vcpus)

    def test_dry_run_qemu_command_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            iso = os.path.join(td, "live.iso")
            dry = soak.build_qemu_dry_run(
                workdir=td,
                iso=iso,
                cycles=3,
                mem_mib=4096,
                vcpus=4,
                accel="kvm",
            )
            self.assertFalse(dry["executed"])
            self.assertTrue(dry["read_only_host"])
            self.assertFalse(dry["secrets_read"])
            self.assertEqual(dry["host_devices_touched"], [])
            argv = dry["qemu_argv"]
            self.assertIn("q35,accel=kvm,smm=on", argv)
            self.assertIn("driver=cfi.pflash01,property=secure,value=on", argv)
            self.assertIn("-no-reboot", argv)
            self.assertIn("-net", argv)
            self.assertIn("none", argv)
            self.assertIn("tpm-tis,tpmdev=tpm0", argv)
            self.assertIn("virtio-gpu-pci", argv)
            self.assertIn("qemu-xhci", argv)
            self.assertIn("usb-kbd", argv)
            self.assertIn("-cdrom", argv)
            self.assertEqual(sum(1 for a in argv if a.startswith("nvme,serial=")), 2)

    def test_run_emits_honest_skipped_report_and_passes_validator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rep = soak.run_soak(workdir=td, cycles=2, accel="auto")
            self.assertEqual(soak.validate_report(rep), [])
            self.assertEqual(rep["overall"]["verdict"], "incomplete")
            self.assertEqual(rep["overall"]["exit_code"], 2)
            self.assertTrue(rep["accounting_ok"])
            self.assertEqual(rep["counts"]["fail"], 0)
            self.assertGreater(rep["counts"]["skip"], 0)
            for st in rep["stages"]:
                if st["status"] == "skipped":
                    self.assertTrue(st["reason"].startswith("skipped:"))

    def test_validate_report_rejects_tampering_and_bad_types(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = soak.run_soak(workdir=td, cycles=2, accel="auto")

            # bool masquerading as int in counts
            r = copy.deepcopy(base)
            r["counts"]["fail"] = False
            self.assertTrue(soak.validate_report(r))

            # NaN duration
            r = copy.deepcopy(base)
            r["stages"][0]["duration_ms"] = float("nan")
            self.assertTrue(soak.validate_report(r))

            # Negative duration
            r = copy.deepcopy(base)
            r["stages"][0]["duration_ms"] = -1.0
            self.assertTrue(soak.validate_report(r))

            # Missing stage
            r = copy.deepcopy(base)
            r["stages"].pop()
            self.assertTrue(soak.validate_report(r))

            # Extra stage
            r = copy.deepcopy(base)
            r["stages"].append({"name": "extra", "status": "pass", "reason": "ok", "duration_ms": 0})
            self.assertTrue(soak.validate_report(r))

            # Bad skipped reason prefix
            r = copy.deepcopy(base)
            for st in r["stages"]:
                if st["status"] == "skipped":
                    st["reason"] = "missing"
                    break
            self.assertTrue(soak.validate_report(r))

            # Mismatched verdict/exit_code
            r = copy.deepcopy(base)
            r["overall"]["verdict"] = "pass"
            r["overall"]["exit_code"] = 0
            self.assertTrue(soak.validate_report(r))

            # Safety invariant violated
            r = copy.deepcopy(base)
            r["secrets_read"] = True
            self.assertTrue(soak.validate_report(r))

            r = copy.deepcopy(base)
            r["host_devices_touched"] = ["/dev/nvme0n1"]
            self.assertTrue(soak.validate_report(r))

    def test_cli_subcommands_end_to_end(self) -> None:
        script = str(SCRIPT_DIR / "elysian_cyrene_vm_e2e_soak.py")
        p_self = subprocess.run([sys.executable, "-B", script, "self-test"], capture_output=True, text=True)
        self.assertEqual(p_self.returncode, 0, p_self.stdout + p_self.stderr)
        self.assertEqual(json.loads(p_self.stdout)["overall"]["verdict"], "pass")

        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "report.json")
            p_run = subprocess.run(
                [sys.executable, "-B", script, "run", "--workdir", td, "--out", out_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_run.returncode, 2)
            p_val = subprocess.run(
                [sys.executable, "-B", script, "validate-report", "--report", out_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_val.returncode, 0, p_val.stdout)
            self.assertTrue(json.loads(p_val.stdout)["ok"])

            p_bad = subprocess.run(
                [sys.executable, "-B", script, "dry-run-qemu", "--workdir", "/dev/nvme0n1"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_bad.returncode, 3)


if __name__ == "__main__":
    unittest.main()
