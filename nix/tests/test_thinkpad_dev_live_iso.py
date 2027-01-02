"""Contract tests for the ThinkPad P16 Gen 2 Developer LiveUSB ISO and M57.3 security audit (DAB-3467, DAB-3468)."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
MODULE_NIX = REPO_ROOT / "nix" / "modules" / "thinkpad-dev-live-iso.nix"
LIVE_USB_NIX = REPO_ROOT / "nix" / "modules" / "live-usb.nix"
DEV_ENV_NIX = REPO_ROOT / "nix" / "modules" / "elysian-dev-env.nix"
TP_HW_NIX = REPO_ROOT / "nix" / "hardware" / "thinkpad-p16-gen2.nix"
SURFACE_HW_NIX = REPO_ROOT / "nix" / "hardware" / "surface-x1e80100.nix"
TP_PROFILE_NIX = REPO_ROOT / "nix" / "profiles" / "workstations" / "thinkpad-p16-gen2" / "default.nix"
SURFACE_PROFILE_NIX = REPO_ROOT / "nix" / "profiles" / "workstations" / "surface-arm64" / "default.nix"
RUNBOOK_MD = REPO_ROOT / "docs" / "runbooks" / "thinkpad-surface-liveusb.md"
FLAKE_NIX = REPO_ROOT / "flake.nix"


class TestThinkpadDevLiveIso(unittest.TestCase):
    def test_module_composes_live_usb_hardware_and_nested_virt(self) -> None:
        text = MODULE_NIX.read_text(encoding="utf-8")

        for required in (
            "./live-usb.nix",
            "../hardware/thinkpad-p16-gen2.nix",
            "options.elysian.thinkpadDevLiveIso",
            'default = "elysian-thinkpad-live";',
            'default = "ELYSIAN_TP_DEV";',
            'default = "/agents/elysian/vms";',
            'hardwareProfile = lib.mkDefault "laptop-thinkpad-p16";',
            "makeEfiBootable = lib.mkOverride 300 true;",
            "makeUsbBootable = lib.mkOverride 300 true;",
            '"kvm_intel"',
            '"kvm_amd"',
            '"vhost_vsock"',
            '"vhost_net"',
            "options kvm_amd nested=1",
            "OVMF.fd",
            "antigravityPackage",
            "elysian-antigravity-setup",
            "devEnvPackage",
            "M28.6",
        ):
            self.assertIn(required, text, f"missing {required!r} in {MODULE_NIX}")

        # Must fail closed on protected paths and keep ISO9660 volume ID <= 32 chars.
        for denied in (
            '"/boot"',
            '"/etc/nixos"',
            '"/var/lib/sbctl"',
            '"/dev/sdd"',
            '"/tmp"',
            '"/var/tmp"',
            '"/nix/store"',
            's == "rpool"',
        ):
            self.assertIn(denied, text, f"missing M28.6 denylist entry {denied!r}")
        self.assertIn("builtins.stringLength v <= 32", text)

        # Must never collide with Cyrene's installed ZFS hostId or embed secrets.
        self.assertNotIn('hostId = "69e5e3ea"', text)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2013", text)

        # Must not duplicate qemu_kvm alongside live-usb.nix's pkgs.qemu.
        self.assertNotRegex(text, r"\bqemu_kvm\b")

    def test_defaults_match_laptop_thinkpad_p16_preset(self) -> None:
        iso_text = MODULE_NIX.read_text(encoding="utf-8")
        dev_env_text = DEV_ENV_NIX.read_text(encoding="utf-8")

        iso_vcpus = re.search(r"vcpus\s*=\s*lib\.mkOption\s*\{[^}]*default\s*=\s*(\d+);", iso_text)
        iso_mem = re.search(r"memoryMiB\s*=\s*lib\.mkOption\s*\{[^}]*default\s*=\s*(\d+);", iso_text)
        preset_block = re.search(
            r"laptop-thinkpad-p16\s*=\s*\{([^}]*)\};", dev_env_text, re.DOTALL
        )
        self.assertIsNotNone(iso_vcpus)
        self.assertIsNotNone(iso_mem)
        self.assertIsNotNone(preset_block)
        assert iso_vcpus is not None and iso_mem is not None and preset_block is not None

        preset_text = preset_block.group(1)
        preset_vcpus = re.search(r"vcpus\s*=\s*(\d+);", preset_text)
        preset_mem = re.search(r"memoryMiB\s*=\s*(\d+);", preset_text)
        self.assertIsNotNone(preset_vcpus)
        self.assertIsNotNone(preset_mem)
        assert preset_vcpus is not None and preset_mem is not None

        self.assertEqual(iso_vcpus.group(1), preset_vcpus.group(1))
        self.assertEqual(iso_mem.group(1), preset_mem.group(1))
        self.assertIn("options kvm_intel nested=1", preset_text)

    def test_flake_exports_thinkpad_dev_live_iso(self) -> None:
        flake_text = FLAKE_NIX.read_text(encoding="utf-8")

        for required in (
            "thinkpad-dev-live-iso = nixpkgs.lib.nixosSystem",
            "./nix/modules/thinkpad-dev-live-iso.nix",
            "thinkpad-dev-live-iso = ./nix/modules/thinkpad-dev-live-iso.nix;",
            "thinkpad-dev-live-iso = thinkpad-dev-live-iso;",
            "thinkpad-dev-live-iso = thinkpad-dev-live-iso.config.system.build.isoImage;",
            "devEnvPackage = elysian-dev-env;",
        ):
            self.assertIn(required, flake_text, f"missing {required!r} in {FLAKE_NIX}")

    def test_m57_3_liveusb_and_workstation_security_hardening(self) -> None:
        iso_text = MODULE_NIX.read_text(encoding="utf-8")
        live_text = LIVE_USB_NIX.read_text(encoding="utf-8")
        tp_hw_text = TP_HW_NIX.read_text(encoding="utf-8")
        surf_hw_text = SURFACE_HW_NIX.read_text(encoding="utf-8")
        tp_prof_text = TP_PROFILE_NIX.read_text(encoding="utf-8")
        surf_prof_text = SURFACE_PROFILE_NIX.read_text(encoding="utf-8")

        # antigravityInstallHint must be shell-escaped, never interpolated raw.
        self.assertIn("install_hint=${lib.escapeShellArg cfg.antigravityInstallHint}", iso_text)
        self.assertIn("printf 'Hint: %s\\n' \"$install_hint\"", iso_text)
        self.assertNotIn('echo "Hint: ${cfg.antigravityInstallHint}"', iso_text)
        self.assertIn("isSafeHostName", iso_text)
        self.assertIn('s == "."', iso_text)

        # live-usb.nix must harden OpenSSH defaults and enforce full M28.6 runtime guards.
        self.assertIn('PermitRootLogin = lib.mkDefault "prohibit-password";', live_text)
        self.assertIn("PasswordAuthentication = lib.mkDefault false;", live_text)
        self.assertNotIn('PermitRootLogin = lib.mkDefault "yes";', live_text)
        self.assertIn('s == "."', live_text)
        self.assertIn("missing value for --target-disk", live_text)
        self.assertIn("missing value for --state-dir", live_text)
        self.assertIn("missing value for --key-path", live_text)
        self.assertIn("refusing protected keyPath", live_text)
        self.assertIn("*/etc/nixos*", live_text)
        self.assertIn("*/var/lib/sbctl*", live_text)
        self.assertIn("*/nix/store*", live_text)

        # Hardware and workstation profiles must validate Bus IDs, DTB paths, and scale.
        self.assertIn("isSafeScale", tp_hw_text)
        self.assertIn("isSafeScale", surf_hw_text)
        self.assertIn("isValidPciBusId", tp_prof_text)
        self.assertIn("isSafeDtbRelPath", surf_prof_text)
        self.assertIn('lib.hasSuffix ".dtb" p', surf_prof_text)

        # Zero em/en dashes or embedded private key headers across audited files.
        for path, content in (
            (MODULE_NIX, iso_text),
            (LIVE_USB_NIX, live_text),
            (TP_HW_NIX, tp_hw_text),
            (SURFACE_HW_NIX, surf_hw_text),
            (TP_PROFILE_NIX, tp_prof_text),
            (SURFACE_PROFILE_NIX, surf_prof_text),
        ):
            self.assertNotIn("PRIVATE KEY", content, f"secret marker in {path}")

        # Runbook must exist and document both platforms and DAB-638 hardware status.
        runbook = RUNBOOK_MD.read_text(encoding="utf-8")
        for needle in (
            "ThinkPad P16 Gen 2",
            "Surface Pro 11",
            "DAB-3468",
            "hardware-blocked: DAB-638",
            "prohibit-password",
            "c0de1001",
            "elysian-install-nested-dev-env",
        ):
            self.assertIn(needle, runbook, f"missing {needle!r} in {RUNBOOK_MD}")
        self.assertNotIn("\u2014", runbook)
        self.assertNotIn("\u2013", runbook)

    @unittest.skipUnless(shutil.which("nix-instantiate"), "nix-instantiate not installed")
    def test_nix_files_parse(self) -> None:
        for path in (
            MODULE_NIX,
            LIVE_USB_NIX,
            TP_HW_NIX,
            SURFACE_HW_NIX,
            TP_PROFILE_NIX,
            SURFACE_PROFILE_NIX,
            FLAKE_NIX,
        ):
            proc = subprocess.run(
                ["nix-instantiate", "--parse", str(path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"nix-instantiate --parse failed for {path}:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
