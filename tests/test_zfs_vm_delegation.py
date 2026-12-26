#!/usr/bin/env python3
"""Offline syntax and policy assertion tests for nix/modules/zfs-vm-delegation.nix."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "zfs-vm-delegation.nix"


class ZfsVmDelegationModuleTests(unittest.TestCase):
    def test_module_static_policy_tokens(self) -> None:
        text = MODULE_PATH.read_text(encoding="utf-8")
        for token in (
            "agents/elysian/cache",
            "agents/elysian/src",
            "agents/elysian/ci",
            "agents/elysian/forge",
            "agents/elysian/vms",
            "rpool",
            ".zfs",
            "keylocation",
            "no_root_squash",
            "root_squash",
            "rw-clone",
            "lib.mkEnableOption",
        ):
            self.assertIn(token, text, f"missing required policy token: {token}")
        self.assertNotIn("\u2014", text, "em dash forbidden")
        self.assertNotIn("/etc/nixos/secrets", text)

    def test_nix_instantiate_parse(self) -> None:
        if shutil.which("nix-instantiate") is None:
            self.skipTest("nix-instantiate not on PATH")
        proc = subprocess.run(
            ["nix-instantiate", "--parse", str(MODULE_PATH)],
            check=False,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
