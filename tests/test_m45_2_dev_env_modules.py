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
CRATE_DIR = REPO_ROOT / "crates" / "os" / "elysian-dev-env"
VERUS_PROOF = CRATE_DIR / "proofs" / "verus" / "m45_2_dev_env_key_polkit.rs"
PROOF_MANIFEST = CRATE_DIR / "proofs" / "manifest.toml"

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

    def test_lifecycle_helper_log_acls_and_efi_only_update(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        for token in (
            "elysian-subhost-vm-ctl",
            "moe.dabney.elysian.subhost.lifecycle",
            "polkit.Result.YES",
            "vmCtl = vmCtlHelperPath;",
            'UMask = "0027";',
            "d:u:${u}:r-x",
            "u:${u}:r-X",
            "u:${u}:--x",
            "--efi-only",
            "updated $efi_target (efi=$got_e)",
            'partOf = [ "elysian-subhost-vm.service" ];',
            "elysian-subhost-wait-sockets",
            "systemctl restart",
        ):
            self.assertIn(token, subhost, f"missing DAB-3486/DAB-3499 token {token!r}")

    def test_non_destructive_restart_helper_and_socket_ordering(self) -> None:
        subhost = SUBHOST_MOD.read_text(encoding="utf-8")
        restart_block = subhost.split("restartHelper = pkgs.writeShellApplication {", 1)[1].split(
            "restartHelperPath =", 1
        )[0]
        for token in (
            'name = "elysian-subhost-restart";',
            'if [ "$#" -ne 0 ]; then',
            "systemctl restart ${lib.escapeShellArgs companionUnits}",
            "elysian-subhost-wait-sockets",
            "exec systemctl restart elysian-subhost-vm.service",
        ):
            self.assertIn(token, restart_block, f"missing restartHelper token {token!r}")
        for forbidden in (
            "zfs",
            "zpool",
            "rm ",
            "mkfs",
            "dd ",
            "destroy",
            "rollback",
            "wipe",
            "truncate",
            "--refresh-base",
        ):
            self.assertNotIn(
                forbidden, restart_block, f"forbidden destructive token {forbidden!r} in restartHelper"
            )

        self.assertIn("moe.dabney.elysian.subhost.restart", subhost)
        self.assertIn("restart = restartHelperPath;", subhost)
        self.assertIn("isSafeStoreHelper restartHelperPath", subhost)
        self.assertIn(
            'ExecStartPre = "${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg swtpmSocket}";',
            subhost,
        )
        self.assertIn(
            'ExecStartPre = "${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg virtiofsSocket}";',
            subhost,
        )

        # Ensure companion units remain partOf elysian-subhost-vm and VM waits on sockets.
        vm_block = subhost.split("elysian-subhost-vm = {", 1)[1]
        for token in (
            '"elysian-subhost-swtpm.service"',
            '"elysian-subhost-virtiofsd.service"',
            "elysian-subhost-wait-sockets",
        ):
            self.assertIn(token, vm_block, f"missing VM ordering token {token!r}")

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn(
            "ELYSIAN_SUBHOST_RESTART_HELPER = config.services.elysianSubhostVm.polkitHelpers.restart;",
            dev_env,
        )

        main_rs = (CRATE_DIR / "src" / "main.rs").read_text(encoding="utf-8")
        for token in (
            '"restart"',
            "parse_restart_args",
            "POLKIT_ACTION_RESTART",
            "ELYSIAN_SUBHOST_RESTART_HELPER",
            "SYSTEM_RESTART_HELPER_LINK",
            "build_restart_cmd",
        ):
            self.assertIn(token, main_rs, f"missing restart CLI wiring token {token!r}")

        commands_rs = (CRATE_DIR / "src" / "commands.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn parse_restart_args", commands_rs)
        self.assertIn("pub fn build_restart_cmd", commands_rs)

        import json

        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          sys = flake.inputs.nixpkgs.lib.nixosSystem {{
            system = "x86_64-linux";
            modules = [
              flake.nixosModules.elysianDevEnv
              {{
                networking.hostName = "restart-test";
                system.stateVersion = "25.11";
                services.elysianDevEnv = {{
                  enable = true;
                  devUsers = [ "dev" ];
                }};
              }}
            ];
          }};
          c = sys.config;
        in {{
          helper = c.services.elysianSubhostVm.polkitHelpers.restart;
          envHelper = c.environment.sessionVariables.ELYSIAN_SUBHOST_RESTART_HELPER;
          swtpmPartOf = c.systemd.services.elysian-subhost-swtpm.partOf;
          vmRequires = c.systemd.services.elysian-subhost-vm.requires;
          vmAfter = c.systemd.services.elysian-subhost-vm.after;
          vmExecStartPre = c.systemd.services.elysian-subhost-vm.serviceConfig.ExecStartPre;
        }}
        """
        proc = subprocess.run(
            ["nix", "eval", "--no-write-lock-file", "--impure", "--json", "--expr", expr],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"nix eval failed for restart helper: {proc.stderr}")
        data = json.loads(proc.stdout)
        self.assertTrue(data["helper"].startswith("/nix/store/"))
        self.assertTrue(data["helper"].endswith("/bin/elysian-subhost-restart"))
        self.assertEqual(data["envHelper"], data["helper"])
        self.assertIn("elysian-subhost-vm.service", data["swtpmPartOf"])
        self.assertIn("elysian-subhost-swtpm.service", data["vmRequires"])
        self.assertIn("elysian-subhost-swtpm.service", data["vmAfter"])
        self.assertIn("elysian-subhost-wait-sockets", data["vmExecStartPre"])

    def test_hardware_profile_presets_and_eval(self) -> None:
        import json

        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        for token in (
            "hardwareProfile",
            "workstation",
            "laptop-thinkpad-p16",
            "tablet-surface-pro11",
            "options kvm_intel nested=1",
            "kvm-intel.nested=1",
            "kvm-arm.mode=nested",
            "ELYSIAN_DEV_ENV_IDLE_POLICY",
            "ELYSIAN_DEV_ENV_VIRT_BACKEND",
            "balanced-battery",
        ):
            self.assertIn(token, dev_env, f"missing M57.1 token {token!r}")

        def eval_profile(system: str, profile: str) -> dict:
            expr = f"""
            let
              flake = builtins.getFlake "path:{REPO_ROOT}";
              sys = flake.inputs.nixpkgs.lib.nixosSystem {{
                system = "{system}";
                modules = [
                  flake.nixosModules.elysianDevEnv
                  {{
                    networking.hostName = "profile-test";
                    system.stateVersion = "25.11";
                    services.elysianDevEnv = {{
                      enable = true;
                      hardwareProfile = "{profile}";
                      devUsers = [ "dev" ];
                    }};
                  }}
                ];
              }};
              c = sys.config;
            in {{
              vcpus = c.services.elysianSubhostVm.vcpus;
              memoryMiB = c.services.elysianSubhostVm.memoryMiB;
              bootMode = c.services.elysianSubhostVm.bootMode;
              autoStart = c.services.elysianSubhostVm.autoStart;
              modprobe = c.boot.extraModprobeConfig;
              kernelParams = c.boot.kernelParams;
              powerProfiles = c.services.power-profiles-daemon.enable;
              thermald = c.services.thermald.enable;
              virtBackend = c.environment.variables.ELYSIAN_DEV_ENV_VIRT_BACKEND;
              idlePolicy = c.environment.variables.ELYSIAN_DEV_ENV_IDLE_POLICY;
              polkit = c.services.elysianSubhostVm.enablePolkitDelegation;
            }}
            """
            proc = subprocess.run(
                ["nix", "eval", "--no-write-lock-file", "--impure", "--json", "--expr", expr],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"nix eval failed for {profile}: {proc.stderr}")
            return json.loads(proc.stdout)

        ws = eval_profile("x86_64-linux", "workstation")
        self.assertEqual(ws["vcpus"], 8)
        self.assertEqual(ws["memoryMiB"], 32768)
        self.assertEqual(ws["bootMode"], "legacy-extra-args")
        self.assertEqual(ws["autoStart"], False)
        self.assertEqual(ws["polkit"], True)
        self.assertEqual(ws["idlePolicy"], "performance")
        self.assertEqual(ws["virtBackend"], "kvm-host")

        lp = eval_profile("x86_64-linux", "laptop-thinkpad-p16")
        self.assertEqual(lp["vcpus"], 4)
        self.assertEqual(lp["memoryMiB"], 16384)
        self.assertEqual(lp["bootMode"], "uefi-philia093")
        self.assertEqual(lp["autoStart"], False)
        self.assertIn("options kvm_intel nested=1", lp["modprobe"])
        self.assertIn("kvm-intel.nested=1", lp["kernelParams"])
        self.assertEqual(lp["powerProfiles"], True)
        self.assertEqual(lp["thermald"], True)
        self.assertEqual(lp["idlePolicy"], "balanced-battery")
        self.assertEqual(lp["virtBackend"], "intel-vmx")

        tb = eval_profile("aarch64-linux", "tablet-surface-pro11")
        self.assertEqual(tb["vcpus"], 4)
        self.assertEqual(tb["memoryMiB"], 12288)
        self.assertEqual(tb["bootMode"], "uefi-philia093")
        self.assertEqual(tb["autoStart"], False)
        self.assertIn("kvm-arm.mode=nested", tb["kernelParams"])
        self.assertEqual(tb["powerProfiles"], True)
        self.assertEqual(tb["thermald"], False)
        self.assertEqual(tb["idlePolicy"], "balanced-battery")
        self.assertEqual(tb["virtBackend"], "arm-nv2")


if __name__ == "__main__":
    unittest.main()
