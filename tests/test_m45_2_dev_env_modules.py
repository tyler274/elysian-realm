"""Contract tests for M45.2 (DAB-1846) turnkey dev-env NixOS modules."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SUBHOST_MOD = REPO_ROOT / "nix" / "modules" / "elysian-subhost-vm.nix"
DEV_ENV_MOD = REPO_ROOT / "nix" / "modules" / "elysian-dev-env.nix"
FLAKE_NIX = REPO_ROOT / "flake.nix"
CRATE_DIR = REPO_ROOT / "crates" / "elysian-dev-env"
VERUS_PROOF = REPO_ROOT / "formal" / "verus" / "m45_2_dev_env_key_polkit.rs"
PROOF_MANIFEST = REPO_ROOT / "formal" / "proof-manifest.d" / "m45-2-dev-env-key-polkit.toml"

# Constructed dynamically so this test file itself stays clean of legacy naming.
LEGACY_TOKEN = "".join(("c", "o", "d", "a"))


class M45DevEnvModuleTests(unittest.TestCase):
    """Static and parser invariants for M45.2 NixOS modules and crate."""

    def test_required_files_exist(self) -> None:
        for path in (SUBHOST_MOD, DEV_ENV_MOD, FLAKE_NIX, CRATE_DIR, VERUS_PROOF, PROOF_MANIFEST):
            self.assertTrue(path.exists(), f"missing required deliverable: {path}")

    def test_nix_parse_succeeds(self) -> None:
        for path in (SUBHOST_MOD, DEV_ENV_MOD, FLAKE_NIX):
            proc = subprocess.run(
                ["nix-instantiate", "--parse", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"nix parse failed for {path}: {proc.stderr}")

    def test_subhost_module_security_invariants(self) -> None:
        text = SUBHOST_MOD.read_text(encoding="utf-8")
        # M28.6 storage denylist must be enforced unconditionally.
        for token in (
            "144d:a80a",
            "144d:a80c",
            "rpool",
            "/boot",
            "/etc/nixos",
            "/var/lib/sbctl",
            "/dev/sdd",
            "/tmp",
            "/var/tmp",
        ):
            self.assertIn(token, text, f"missing denylist token {token!r} in subhost module")

        # Polkit actions must be scoped and pinned under /nix/store/.
        self.assertIn("moe.dabney.elysian.subhost.manage", text)
        self.assertIn("moe.dabney.elysian.subhost.enroll-key", text)
        self.assertIn("elysian-subhost-enroll-key", text)
        self.assertIn("org.freedesktop.policykit.exec.path", text)
        self.assertIn("/nix/store/", text)
        self.assertIn("enablePolkitDelegation", text)

        # Generalized host support (x86_64/aarch64, devUsers, stateDir, vcpus, memoryMiB).
        for opt in (
            "devUsers",
            "stateDir",
            "vcpus",
            "memoryMiB",
            "hardwarePassthrough",
            "qemu-system-aarch64",
            "qemu-system-x86_64",
            "swtpm",
            "virtiofsd",
            "elysian-subhost",
        ):
            self.assertIn(opt, text, f"missing option/feature {opt!r} in subhost module")

        # Must forbid private keys inside /nix/store and keep default disabled.
        self.assertIn("mkEnableOption", text)
        self.assertIn("elysian_dev_ed25519", text)
        self.assertNotIn("PRIVATE KEY", text)

    def test_dev_env_module_askpass_and_wrapping(self) -> None:
        text = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn("./elysian-subhost-vm.nix", text)
        self.assertIn("services.elysianSubhostVm", text)
        self.assertIn("programs.ssh.startAgent", text)
        self.assertIn("SSH_ASKPASS_REQUIRE", text)
        self.assertIn("prefer", text)
        self.assertIn("SSH_ASKPASS", text)
        self.assertIn("enableDesktopAskpass", text)
        self.assertIn("elysian-dev-ssh-agent", text)
        self.assertIn("elysian-dev-ssh-agent.sock", text)
        self.assertIn("elysian-dev-env", text)
        self.assertIn('vmDir = lib.mkDefault "${cfg.stateDir}/subhost-l1"', text)
        self.assertIn('tmpDir = lib.mkDefault "${cfg.stateDir}/subhost-l1/.tmp"', text)
        self.assertIn('authorizedKeysFile = lib.mkDefault "${cfg.stateDir}/authorized_keys"', text)
        self.assertNotIn("PRIVATE KEY", text)

    def test_base_image_auto_provision_and_distinct_vm_dir(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        for token in (
            "cfg.baseImagePackage != null",
            "sha256sum",
            "zfs snapshot -o org.elysian:image-path=",
            "zfs clone -o mountpoint=${lib.escapeShellArg cfg.vmDir}",
            "cfg.vmDir != cfg.stateDir",
        ):
            self.assertIn(token, subhost, f"missing M45.6 invariant {token!r}")

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn('default = "/agents/elysian/vms";', dev_env)
        self.assertIn('vmDir = lib.mkDefault "${cfg.stateDir}/subhost-l1";', dev_env)

    def test_helper_auto_resolution_and_mktemp_hardening(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        self.assertIn("polkitHelpers = lib.mkOption", subhost)
        self.assertIn('if [ -L "$dst_img" ]; then', subhost)
        self.assertIn('mktemp "$base_mnt/.${cfg.diskImageName}.tmp.XXXXXX"', subhost)

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn("ELYSIAN_SUBHOST_ENROLL_HELPER", dev_env)
        self.assertIn("ELYSIAN_SUBHOST_RESET_HELPER", dev_env)
        self.assertIn("environment.sessionVariables", dev_env)

        main_rs = (CRATE_DIR / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn("resolve_polkit_helper", main_rs)
        self.assertIn("fs::canonicalize", main_rs)
        self.assertIn("SYSTEM_ENROLL_HELPER_LINK", main_rs)
        self.assertIn("SYSTEM_RESET_HELPER_LINK", main_rs)

    def test_logging_module_and_logd_wiring(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        for token in (
            "elysian-subhost-logd",
            "serial.sock",
            "reconnect-ms=250",
            "chardev:serial0",
            "LogRateLimitIntervalSec",
            "LogRateLimitBurst",
            "cfg.logging.logDir != cfg.vmDir",
            "collectorPackage",
        ):
            self.assertIn(token, subhost, f"missing logging token {token!r}")

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn("logging.collectorPackage = lib.mkDefault cfg.package;", dev_env)

    def test_flake_exports_m45_2_outputs(self) -> None:
        text = FLAKE_NIX.read_text(encoding="utf-8")
        for export in (
            "elysianSubhostVm",
            "elysianDevEnv",
            "elysian-dev-env = mkWorkspaceCrate",
            "elysian-dev-env = mkApp elysian-dev-env",
        ):
            self.assertIn(export, text, f"missing flake export {export!r}")

    def test_zero_legacy_name_hits_in_deliverables(self) -> None:
        files = [SUBHOST_MOD, DEV_ENV_MOD, VERUS_PROOF, PROOF_MANIFEST]
        files.extend(p for p in CRATE_DIR.rglob("*") if p.is_file())
        pattern = re.compile(LEGACY_TOKEN, re.IGNORECASE)
        for path in files:
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(
                pattern.search(content),
                f"forbidden legacy token found in {path}",
            )

    def test_zero_unsafe_in_crate(self) -> None:
        for path in (CRATE_DIR / "src").rglob("*.rs"):
            content = path.read_text(encoding="utf-8")
            self.assertNotRegex(content, r"\bunsafe\s*\{", f"unsafe block in {path}")
            self.assertNotIn("kani::assume", content, f"kani::assume in {path}")

    def test_decoupled_selfboot_l1_options_and_helper(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        for token in (
            "bootMode",
            "direct-mutable",
            "uefi-philia093",
            "legacy-extra-args",
            "elysian-subhost-update-boot",
            "moe.dabney.elysian.subhost.update-boot",
            "updateBoot = updateBootHelperPath;",
            "@pre-update-",
            "bootindex=1",
        ):
            self.assertIn(token, subhost, f"missing M45.24 token {token!r}")

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn("bootMode = lib.mkDefault cfg.bootMode;", dev_env)
        self.assertIn("ELYSIAN_SUBHOST_UPDATE_BOOT_HELPER", dev_env)

        main_rs = (CRATE_DIR / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertIn('"update-l1"', main_rs)
        self.assertIn("SYSTEM_UPDATE_BOOT_HELPER_LINK", main_rs)


if __name__ == "__main__":
    unittest.main()
