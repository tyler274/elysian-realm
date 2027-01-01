#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression oracle ensuring L1 sub-host config stays free of temporary workarounds (DAB-3380)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
L1_MODULE = REPO_ROOT / "nix" / "subhost-l1-system.nix"
FLAKE_LOCK = REPO_ROOT / "flake.lock"


class SubhostL1CleanOracleTests(unittest.TestCase):
    def test_no_temporary_systemd_or_pam_workarounds(self) -> None:
        text = L1_MODULE.read_text(encoding="utf-8")
        forbidden = (
            "UsePAM = false",
            "services.timesyncd.enable = lib.mkDefault false",
            "PrivateMounts = lib.mkForce false",
            "ProtectHostname = lib.mkForce false",
            "StartLimitBurst = 3",
            "StartLimitBurst = 2",
        )
        for token in forbidden:
            self.assertNotIn(token, text, f"temporary workaround reappeared: {token}")

        required = (
            "PasswordAuthentication = false;",
            "KbdInteractiveAuthentication = false;",
            'PermitRootLogin = "prohibit-password";',
            'hashedPassword = "*";',
            'additionalSpace ? "98304M"',
            '_module.args.additionalSpace = lib.mkDefault "98304M";',
            '"r! /nix/var/nix/daemon-socket/socket"',
            "systemd.sockets.nix-daemon.socketConfig.RemoveOnStop = true;",
            "nix.settings.trusted-users = [",
        )
        for token in required:
            self.assertIn(token, text, f"required hardening/config missing: {token}")
        self.assertNotIn("inputs.lanzaboote.nixosModules.lanzaboote", text)

        philia_text = (REPO_ROOT / "nix" / "modules" / "philia093.nix").read_text(
            encoding="utf-8"
        )
        self.assertIn("options,", philia_text)
        self.assertIn("lib.optionalAttrs (options.boot ? lanzaboote)", philia_text)

        vm_text = (REPO_ROOT / "nix" / "modules" / "elysian-subhost-vm.nix").read_text(
            encoding="utf-8"
        )
        for subcmd in (
            "fsck)",
            "resize)",
            "update-esp)",
            "validate_log_dir",
            "alloc_log",
            "mktemp -p",
            "validate_efi_src",
            "validate_boot_gen",
            "pkgs.e2fsprogs",
            "pkgs.parted",
            "pkgs.gptfdisk",
            "in_prev",
        ):
            self.assertIn(subcmd, vm_text, f"missing vm-ctl contract token: {subcmd}")

    def test_flake_lock_pins_elysia_m45_19_prereqs(self) -> None:
        lock = json.loads(FLAKE_LOCK.read_text(encoding="utf-8"))
        elysia_rev = lock["nodes"]["elysia"]["locked"]["rev"]
        self.assertEqual(
            elysia_rev,
            "8480422029c5bda34a1e3e647ce634f7f5ecb494",
            f"unexpected elysia rev: {elysia_rev}",
        )

    def test_nix_eval_clean_systemd_and_ssh_defaults(self) -> None:
        if not shutil.which("nix"):
            self.skipTest("nix not available")
        expr = (
            "let f = builtins.getFlake \"path:"
            + str(REPO_ROOT)
            + "\"; cfg = f.nixosConfigurations.subhost-l1.config; in { "
            "usePam = cfg.services.openssh.settings.UsePAM; "
            "passwordAuth = cfg.services.openssh.settings.PasswordAuthentication; "
            "kbdInteractive = cfg.services.openssh.settings.KbdInteractiveAuthentication; "
            "timesyncdEnable = cfg.services.timesyncd.enable; "
            "udevdPrivateMounts = cfg.systemd.services.systemd-udevd.serviceConfig.PrivateMounts or null; "
            "udevdProtectHostname = cfg.systemd.services.systemd-udevd.serviceConfig.ProtectHostname or null; "
            "}"
        )
        proc = subprocess.run(
            ["nix", "eval", "--impure", "--json", "--expr", expr],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data["usePam"])
        self.assertFalse(data["passwordAuth"])
        self.assertFalse(data["kbdInteractive"])
        self.assertTrue(data["timesyncdEnable"])
        self.assertNotEqual(data["udevdPrivateMounts"], False)
        self.assertNotEqual(data["udevdProtectHostname"], False)


if __name__ == "__main__":
    unittest.main()
