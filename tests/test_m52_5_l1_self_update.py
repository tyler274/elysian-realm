"""Static verification tests for M52.5 L1 self-update & narrow sudo hardening."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUBHOST_NIX = ROOT / "nix" / "subhost-l1-system.nix"


class TestM525L1SelfUpdate(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SUBHOST_NIX.read_text(encoding="utf-8")

    def test_narrow_sudo_rules_without_blanket_all(self) -> None:
        self.assertIn("security.sudo.extraRules", self.text)
        block_match = re.search(
            r"security\.sudo\.extraRules\s*=\s*\[(?P<body>.*?)\n  \];",
            self.text,
            re.DOTALL,
        )
        self.assertIsNotNone(block_match, "missing security.sudo.extraRules block")
        body = block_match.group("body")
        self.assertIn('users = [ "elysian" ];', body)
        self.assertIn('options = [ "NOPASSWD" ];', body)
        expected_cmds = [
            "/run/current-system/sw/bin/elysian-l1-self-update",
            "/run/current-system/sw/bin/nixos-rebuild",
            "/run/current-system/sw/bin/systemctl",
            "/run/current-system/sw/bin/mount",
            "/run/current-system/sw/bin/umount",
        ]
        for cmd in expected_cmds:
            self.assertIn(f'"{cmd}"', body)
        self.assertNotIn('"ALL"', body)

    def test_self_update_guards_boot_mountpoint(self) -> None:
        fn_match = re.search(
            r'name\s*=\s*"elysian-l1-self-update";(?P<body>.*?)\}\)',
            self.text,
            re.DOTALL,
        )
        self.assertIsNotNone(fn_match, "missing elysian-l1-self-update definition")
        body = fn_match.group("body")
        self.assertIn("pkgs.util-linux", body)
        self.assertIn("if ! mountpoint -q /boot; then", body)
        self.assertIn(
            "mount -t vfat -o rw,fmask=0077,dmask=0077 /dev/disk/by-label/ESP /boot",
            body,
        )
        self.assertIn("elysian-l1-self-update: /boot is not mounted", body)
        guard_pos = body.index("mountpoint -q /boot ||")
        mkdir_pos = body.index("mkdir -p /boot/EFI/elysia")
        self.assertLess(guard_pos, mkdir_pos, "/boot guard must precede mkdir")

    def test_elysian_boot_mount_service_present(self) -> None:
        self.assertIn("systemd.services.elysian-boot-mount", self.text)
        svc_match = re.search(
            r"systemd\.services\.elysian-boot-mount\s*=\s*\{(?P<body>.*?)\n  \};",
            self.text,
            re.DOTALL,
        )
        self.assertIsNotNone(svc_match, "missing elysian-boot-mount service block")
        body = svc_match.group("body")
        self.assertIn('ConditionPathExists = "/dev/disk/by-label/ESP";', body)
        self.assertIn('Type = "oneshot";', body)
        self.assertIn("RemainAfterExit = true;", body)
        self.assertIn("mount -t vfat -o rw,fmask=0077,dmask=0077 /dev/disk/by-label/ESP /boot", body)


if __name__ == "__main__":
    unittest.main()
