"""Static verification tests for M53.1 (DAB-3453) L1 self-hosting dev toolchain."""

from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUBHOST_DEV = ROOT / "nix" / "subhost-dev-profile.nix"
SUBHOST_SYS = ROOT / "nix" / "subhost-l1-system.nix"


class TestM531L1DevToolchain(unittest.TestCase):
    def setUp(self) -> None:
        self.dev = SUBHOST_DEV.read_text(encoding="utf-8")
        self.sys = SUBHOST_SYS.read_text(encoding="utf-8")

    def test_tmpfiles_owned_by_elysian_0770(self) -> None:
        expected_dirs = [
            "/agents/elysian/host",
            "/agents/elysian/host/work",
            "/agents/elysian/host/tmp",
            "/agents/elysian/host/cache",
            "/agents/elysian/host/cache/target",
            "/agents/elysian/vms",
        ]
        for d in expected_dirs:
            self.assertIn(f'"d {d} 0770 elysian users -"', self.dev)
        self.assertNotIn("0750 root users", self.dev)

    def test_gh_and_cached_formal_tools_present(self) -> None:
        self.assertIn("\n      gh\n", self.dev)
        for tool in ("pkgs.lean4", "pkgs.z3", "pkgs.cvc5", "pkgs.jaq"):
            self.assertIn(tool, self.dev)

    def test_non_pty_sudo_and_esp_mount_opts(self) -> None:
        self.assertIn("security.sudo.extraConfig", self.sys)
        self.assertIn("Defaults:elysian !use_pty", self.sys)
        self.assertEqual(
            self.sys.count(
                "mount -t vfat -o rw,fmask=0077,dmask=0077 /dev/disk/by-label/ESP /boot"
            ),
            2,
        )


if __name__ == "__main__":
    unittest.main()
