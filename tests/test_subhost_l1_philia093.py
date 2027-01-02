#!/usr/bin/env python3
"""Offline unit tests for L1 PhiLia093 -> Elysia default + Linux 6.18 fallback (DAB-1586)."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parent.parent
SUBHOST_NIX = ROOT / "nix" / "subhost-l1-system.nix"
SMOKE_PY = ROOT / "scripts" / "smoke-subhost-l1.py"


def _resolve_scratch_parent() -> Path | None:
    for raw in (
        "/agents/elysian/host/tmp",
        os.environ.get("RUNNER_TEMP"),
        os.environ.get("TMPDIR"),
    ):
        if not raw:
            continue
        p = Path(raw)
        s = str(p)
        if p.is_dir() and not (
            s == "/tmp"
            or s.startswith("/tmp/")
            or s == "/var/tmp"
            or s.startswith("/var/tmp/")
        ):
            return p
    return None


SCRATCH_PARENT = _resolve_scratch_parent()


def _load_smoke_module():
    spec = importlib.util.spec_from_file_location("smoke_subhost_l1", SMOKE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SubhostL1Philia093Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(
            prefix="test-l1-philia-", dir=SCRATCH_PARENT
        )
        self.base = Path(self._td.name)
        self.smoke = _load_smoke_module()
        self.dummy_image = self.base / "l1-root.raw"
        self.dummy_ovmf_code = self.base / "OVMF_CODE.fd"
        self.dummy_ovmf_vars = self.base / "OVMF_VARS.fd"
        for p in (self.dummy_image, self.dummy_ovmf_code, self.dummy_ovmf_vars):
            p.write_bytes(b"placeholder")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_subhost_nix_enables_philia093_and_preserves_stage2(self) -> None:
        text = SUBHOST_NIX.read_text(encoding="utf-8")
        self.assertIn("./modules/philia093.nix", text)
        self.assertIn("boot.loader.systemd-boot.enable = lib.mkForce false;", text)
        self.assertIn("usePhiLia093 = true;", text)
        self.assertIn('default-entry = "elysia";', text)
        self.assertIn("elysia-x86_64.efi", text)
        self.assertIn("philia093-x86_64.efi", text)
        self.assertIn("[entries.linux-618-fallback]", text)
        self.assertIn("elysian-l1-seed", text)
        self.assertIn("elysian-l1-vsock-ssh", text)
        self.assertIn("elysian-l1-pilot-runner", text)
        self.assertIn("elysian-l1-readiness", text)
        self.assertIn('device = "elysian-cache";', text)
        self.assertNotIn('pkiBundle = "/var/lib/sbctl"', text)

    def test_subhost_nix_wave89_hardening_and_tools(self) -> None:
        text = SUBHOST_NIX.read_text(encoding="utf-8")
        # L1-1: 0660 root:kvm device node rules.
        self.assertIn('KERNEL=="kvm", OWNER="root", GROUP="kvm", MODE="0660"', text)
        self.assertIn('KERNEL=="vhost-vsock", OWNER="root", GROUP="kvm", MODE="0660"', text)
        self.assertIn('KERNEL=="vsock", OWNER="root", GROUP="kvm", MODE="0660"', text)
        # L1-3: noexec on read-only cache-ro and virtiofs seed mount.
        cache_ro_block = text.split('fileSystems."/agents/elysian/cache-ro" = {', 1)[1].split("};", 1)[0]
        self.assertIn('"noexec"', cache_ro_block)
        self.assertIn("ro,nodev,nosuid,noexec elysian-seed", text)
        # M59.2: opt-in modules imported (disabled by default) and audio group present.
        for mod in (
            "./modules/elysian-pipewire-live.nix",
            "./modules/elysian-systemd.nix",
            "./modules/win-compat-runtime.nix",
            "./modules/elysian-rattle.nix",
            "./modules/elysian-antt.nix",
            "./modules/elysian-simpipe-oracle.nix",
        ):
            self.assertIn(mod, text)
        elysian_user_block = text.split("users.users.elysian = {", 1)[1].split("};", 1)[0]
        self.assertIn('"audio"', elysian_user_block)
        tmpfiles_block = text.split("systemd.tmpfiles.rules = [", 1)[1].split("];", 1)[0]
        self.assertIn('"r! /nix/var/nix/daemon-socket/socket"', tmpfiles_block)
        self.assertIn('"R! /homeless-shelter - - - -"', tmpfiles_block)
        rattle_text = (ROOT / "nix" / "modules" / "elysian-rattle.nix").read_text(encoding="utf-8")
        antt_text = (ROOT / "nix" / "modules" / "elysian-antt.nix").read_text(encoding="utf-8")
        self.assertIn(
            'default = if anttEnabled then anttCfg.cacheDir else "/var/cache/elysian-antt";',
            rattle_text,
        )
        self.assertIn('default = "/var/cache/elysian-antt";', antt_text)
        # Atomic ESP file writes.
        self.assertIn("def atomic_copy(", text)
        self.assertIn("os.replace(tmp, dst)", text)
        # Wave 89 guest validation tools and Lavapipe ICD.
        for pkg in (
            "tpm2-tools",
            "xfsprogs",
            "f2fs-tools",
            "bcachefs-tools",
            "nfs-utils",
            "rdma-core",
            "mesa",
            "vulkan-loader",
            "vulkan-tools",
        ):
            self.assertIn(pkg, text)
        self.assertIn("lvp_icd.x86_64.json", text)
        self.assertIn("hardware.graphics.enable = true;", text)

    def test_generated_philia_toml_contract(self) -> None:
        sample = "\n".join(
            [
                "version = 1",
                "",
                "[options]",
                'menu-style = "basic"',
                "menu-timeout = 3",
                'default-entry = "elysia"',
                "",
                "[actions.boot-elysia.chainload]",
                'path = "\\\\EFI\\\\elysia\\\\elysia-x86_64.efi"',
                'options = ["elysia.uefi=philia093-l1"]',
                "",
                "[entries.elysia]",
                'title = "Elysia (Default)"',
                'sort-key = "00-elysia"',
                'actions = ["boot-elysia"]',
                "",
                "[actions.boot-linux-fallback.chainload]",
                'path = "\\\\EFI\\\\nixos\\\\linux-6.18.efi"',
                'linux-initrd = "\\\\EFI\\\\nixos\\\\initrd-6.18"',
                'options = ["init=/nix/store/fake-init", "console=ttyS0,115200n8"]',
                "",
                "[entries.linux-618-fallback]",
                'title = "NixOS Linux 6.18.68 (Fallback)"',
                'sort-key = "10-linux-fallback"',
                'actions = ["boot-linux-fallback"]',
                "",
            ]
        )
        doc = tomllib.loads(sample)
        self.assertEqual(doc["version"], 1)
        self.assertEqual(doc["options"]["default-entry"], "elysia")
        self.assertEqual(doc["options"]["menu-style"], "basic")
        self.assertEqual(
            doc["entries"]["elysia"]["sort-key"], "00-elysia"
        )
        self.assertEqual(
            doc["entries"]["linux-618-fallback"]["sort-key"], "10-linux-fallback"
        )
        self.assertEqual(
            doc["actions"]["boot-elysia"]["chainload"]["path"],
            r"\EFI\elysia\elysia-x86_64.efi",
        )
        self.assertEqual(
            doc["actions"]["boot-linux-fallback"]["chainload"]["linux-initrd"],
            r"\EFI\nixos\initrd-6.18",
        )

    def test_smoke_dry_run_elysia_includes_swtpm(self) -> None:
        args = self.smoke.parse_args(
            [
                "--image",
                str(self.dummy_image),
                "--ovmf-code",
                str(self.dummy_ovmf_code),
                "--ovmf-vars",
                str(self.dummy_ovmf_vars),
                "--scratch-dir",
                str(self.base),
                "--dry-run",
            ]
        )
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SMOKE_PY),
                "--image",
                str(args.image),
                "--ovmf-code",
                str(args.ovmf_code),
                "--ovmf-vars",
                str(args.ovmf_vars),
                "--scratch-dir",
                str(self.base),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DRY_RUN_OK", res.stdout)
        self.assertIn("BOOT_MODE=elysia", res.stdout)
        self.assertIn("SWTPM_CMD=swtpm socket --tpm2", res.stdout)
        self.assertIn("tpm-crb,tpmdev=tpm0", res.stdout)

    def test_smoke_verify_ssh_implies_linux_mode(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SMOKE_PY),
                "--image",
                str(self.dummy_image),
                "--ovmf-code",
                str(self.dummy_ovmf_code),
                "--ovmf-vars",
                str(self.dummy_ovmf_vars),
                "--scratch-dir",
                str(self.base),
                "--verify-ssh",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("BOOT_MODE=linux", res.stdout)
        self.assertIn("hostfwd=tcp:127.0.0.1:2222-:22", res.stdout)

    def test_smoke_rejects_tmp_scratch_dir(self) -> None:
        with self.assertRaises(ValueError):
            self.smoke.validate_scratch_dir(Path("/tmp/bad-l1"))

    def test_parse_menu_entry_index(self) -> None:
        self.assertEqual(
            self.smoke.parse_menu_entry_index(
                "INFO:   [0] Elysia (Default)", "Elysia"
            ),
            0,
        )
        self.assertEqual(
            self.smoke.parse_menu_entry_index(
                "INFO:   [1] NixOS Linux 6.18.68 (Fallback)", "NixOS Linux"
            ),
            1,
        )
        self.assertIsNone(
            self.smoke.parse_menu_entry_index("Boot Menu:", "NixOS Linux")
        )

    def test_verify_elysia_serial_markers(self) -> None:
        good = "\n".join(
            [
                "security posture: secure_boot=disabled, shim=absent, tpm2_pcr_banks=0x00000007",
                "Boot Menu:",
                "  [0] Elysia (Default)",
                "  [1] NixOS Linux 6.18.68 (Fallback)",
                '[elysia-uefi] cmdline="elysia.uefi=philia093-l1"',
                "[elysia-x86_64] UEFI->PVH v1: ready",
            ]
        )
        self.assertEqual(self.smoke.verify_elysia_serial(good), [])
        missing = self.smoke.verify_elysia_serial("Boot Menu:\n  [0] Elysia (Default)\n")
        self.assertGreaterEqual(len(missing), 3)

    def test_l1_readiness_seed_swap_dogfood_and_av_flags(self) -> None:
        text = SUBHOST_NIX.read_text(encoding="utf-8")
        vm_text = (ROOT / "nix" / "modules" / "elysian-subhost-vm.nix").read_text(
            encoding="utf-8"
        )

        # Readiness PATH includes coreutils + /run/current-system/sw/bin and guards sysfs.
        readiness = text.split("systemd.services.elysian-l1-readiness = {", 1)[1].split(
            "hardware.graphics.enable", 1
        )[0]
        self.assertIn("pkgs.coreutils", readiness)
        self.assertIn('export PATH="/run/current-system/sw/bin:$PATH"', readiness)
        self.assertIn("cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || true", readiness)
        self.assertIn("command -v elysia-elyld-probe >/dev/null 2>&1", readiness)

        # Seed authorized_keys regex matches elysian-subhost-enroll-key verbatim.
        seed_regex = r"^(ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{20,}={0,2}( [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?$"
        self.assertIn(seed_regex, vm_text)
        self.assertIn(
            r"^(ssh-ed25519|sk-ssh-ed25519@openssh\.com)\ [A-Za-z0-9+/]{20,}={0,2}(\ [A-Za-z0-9._@:+-][A-Za-z0-9._@:+ -]*)?$",
            text,
        )
        self.assertIn('echo "ELYSIAN_L1_SEED keys_installed=0"', text)

        import re

        compiled = re.compile(seed_regex)
        fake_key = "A" * 44
        self.assertIsNotNone(compiled.fullmatch(f"ssh-ed25519 {fake_key} user@host multi word comment"))
        self.assertIsNotNone(compiled.fullmatch(f"sk-ssh-ed25519@openssh.com {fake_key}= laptop"))
        self.assertIsNone(compiled.fullmatch(f'command="/bin/sh" ssh-ed25519 {fake_key} bad'))
        self.assertIsNone(compiled.fullmatch(f"ssh-rsa {fake_key} rsa"))
        self.assertIsNone(compiled.fullmatch(f"ssh-ed25519 {fake_key} bad\x07ctrl"))

        # Opt-in swap + dogfood stack hook.
        self.assertIn("./modules/elysian-dogfood-stack.nix", text)
        self.assertIn("elysian.dogfoodStack.enable = lib.mkDefault false;", text)
        self.assertIn("options.elysian.subhostL1.swap = {", text)
        self.assertIn("default = 4096;", text)
        self.assertIn('default = "/var/lib/elysian-swapfile";', text)

        # Opt-in QEMU virtio-gpu and Intel HDA audio flags (default false).
        self.assertIn("enableVirtioGpu = lib.mkOption {", vm_text)
        self.assertIn('"virtio-gpu-pci"', vm_text)
        self.assertIn("enableAudio = lib.mkOption {", vm_text)
        self.assertIn('"ich9-intel-hda"', vm_text)
        self.assertIn('"hda-duplex,audiodev=aud0"', vm_text)


if __name__ == "__main__":
    unittest.main()
