"""Contract tests for M45.9 (DAB-1898): L1 ElyMalloc, ElyLD, and uutils wiring."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
FLAKE_NIX = REPO_ROOT / "flake.nix"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SUBHOST_L1 = REPO_ROOT / "nix" / "subhost-l1-system.nix"
SUBHOST_DEV = REPO_ROOT / "nix" / "subhost-dev-profile.nix"
L2_GUEST = REPO_ROOT / "nix" / "packages" / "elysian-sandbox" / "elysia-nixos-guest.nix"
L2_SYSTEMD = (
    REPO_ROOT / "nix" / "packages" / "elysian-sandbox" / "elysia-nixos-systemd.nix"
)
DESKTOP_EX = REPO_ROOT / "nix" / "examples" / "example-full-stack-desktop.nix"
DEV_ENV_L0 = REPO_ROOT / "nix" / "modules" / "elysian-dev-env.nix"


class M459L1ElymallocElyldTests(unittest.TestCase):
    """Static and live Nix evaluation invariants for M45.9 (DAB-1898)."""

    def test_nix_parse_succeeds(self) -> None:
        if shutil.which("nix-instantiate") is None:
            self.skipTest("nix-instantiate unavailable")
        for path in (
            FLAKE_NIX,
            SUBHOST_L1,
            SUBHOST_DEV,
            DESKTOP_EX,
            L2_GUEST,
            L2_SYSTEMD,
        ):
            proc = subprocess.run(
                ["nix-instantiate", "--parse", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode, 0, f"nix parse failed for {path}: {proc.stderr}"
            )

    def test_flake_and_ci_wire_subhost_l1(self) -> None:
        flake_text = FLAKE_NIX.read_text(encoding="utf-8")
        self.assertIn(
            "specialArgs = { inherit inputs elyosToolchainOverlay; };",
            flake_text,
        )
        subhost_block = flake_text.split("subhost-l1-system =", 1)[1].split("};", 1)[0]
        self.assertIn("elyosToolchainOverlay", subhost_block)

        live_usb_block = flake_text.split("elysian-live-usb =", 1)[1].split(
            "subhost-l1-system =", 1
        )[0]
        self.assertIn("./nix/modules/uutils-coreutils.nix", live_usb_block)
        self.assertIn('mode = "elysian-services";', live_usb_block)
        self.assertIn("enableFindutils = true;", live_usb_block)
        self.assertIn("enableDiffutils = true;", live_usb_block)
        self.assertIn("(lib.setPrio (-5) pkgs.selfhostCore)", live_usb_block)
        self.assertNotIn("(lib.hiPrio pkgs.selfhostCore)", live_usb_block)

        ci_text = CI_YML.read_text(encoding="utf-8")
        self.assertIn(
            "nix eval --raw .#nixosConfigurations.subhost-l1.config.system.build.subhostL1Image.drvPath",
            ci_text,
        )

    def test_l0_dev_env_not_switched_to_uutils(self) -> None:
        text = DEV_ENV_L0.read_text(encoding="utf-8")
        self.assertNotIn("uutils-coreutils.nix", text)
        self.assertNotIn("uutilsCoreutils", text)

    def test_subhost_l1_wires_elymalloc_elyld_uutils_and_readiness(self) -> None:
        text = SUBHOST_L1.read_text(encoding="utf-8")
        self.assertIn("inputs.elymalloc.nixosModules.memoryAllocator", text)
        self.assertIn("./modules/uutils-coreutils.nix", text)
        self.assertIn("nixpkgs.overlays = [ elyosToolchainOverlay ];", text)
        self.assertIn('environment.memoryAllocator.provider = "elymalloc";', text)
        self.assertIn("elysian.uutilsCoreutils = {", text)
        self.assertIn("enable = true;", text)
        self.assertIn('mode = "strict-l1-vm";', text)
        self.assertIn("enableFindutils = true;", text)
        self.assertIn("enableDiffutils = true;", text)
        self.assertIn("(lib.setPrio (-5) selfhostCore)", text)
        for token in (
            "elyld",
            "elyld-ld",
            "elymalloc",
            "elysiaGuest.elysia-elyld-probe",
            "elysia-elyld-probe --require-elymalloc",
            "command -v ld.elyld",
            "command -v elyld",
            "/run/current-system/sw/bin/ls --version",
            "ELYSIAN_L1_BOOT_OK kvm=$kvm_ok nested_svm=$nested_ok elymalloc=$elymalloc_ok elyld=$elyld_ok uutils=$uutils_ok",
        ):
            self.assertIn(token, text, f"missing {token!r} in subhost-l1-system.nix")
        self.assertNotIn("replaceStdenv", text)

    def test_desktop_example_enables_uutils_with_collision_free_prio(self) -> None:
        text = DESKTOP_EX.read_text(encoding="utf-8")
        self.assertIn("../modules/uutils-coreutils.nix", text)
        self.assertIn("elysian.uutilsCoreutils = {", text)
        self.assertIn('mode = "elysian-services";', text)
        self.assertIn("enableFindutils = true;", text)
        self.assertIn("enableDiffutils = true;", text)
        self.assertIn("(lib.setPrio (-5) pkgs.selfhostCore)", text)
        self.assertNotIn("(lib.hiPrio pkgs.selfhostCore)", text)

    def test_subhost_dev_profile_gates_elyld_linker_env(self) -> None:
        text = SUBHOST_DEV.read_text(encoding="utf-8")
        for token in (
            "pkgs ? elyld-ld",
            "pkgs ? elyld",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "NIX_CFLAGS_LINK",
            'LD = "${pkgs.elyld}/bin/ld";',
        ):
            self.assertIn(token, text, f"missing {token!r} in subhost-dev-profile.nix")

    def test_l2_guest_profiles_wire_elymalloc_and_elyld_probe(self) -> None:
        guest_text = L2_GUEST.read_text(encoding="utf-8")
        self.assertIn("inputs.elymalloc.overlays.default", guest_text)
        self.assertIn("inputs.elyld.overlays.default", guest_text)
        self.assertIn("libmimalloc.so", guest_text)
        self.assertIn("elysia-elyld-probe --require-elymalloc", guest_text)
        self.assertIn("Linker: ElyLD ", guest_text)
        self.assertIn("uutils-coreutils-noprefix", guest_text)
        self.assertIn("uutils-findutils", guest_text)
        self.assertIn("uutils-diffutils", guest_text)

        systemd_text = L2_SYSTEMD.read_text(encoding="utf-8")
        self.assertIn("inputs.elymalloc.overlays.default", systemd_text)
        self.assertIn("elysiaElyldProbe", systemd_text)
        self.assertIn("libmimalloc.so", systemd_text)
        self.assertIn("elysia-elyld-probe --require-elymalloc", systemd_text)

    def test_live_nix_eval_targets_and_standalone_dev_profile(self) -> None:
        if shutil.which("nix") is None:
            self.skipTest("nix unavailable")

        expr = r"""
let
  f = builtins.getFlake (toString ./.);
  l1 = f.nixosConfigurations.subhost-l1.config;
  usb = f.nixosConfigurations.elysian-live-usb.config;
  desk = f.nixosConfigurations.example-full-stack-desktop.config;
  names = cfg: map (p: p.name or (toString p)) cfg.environment.systemPackages;
  hasPrefix = cfg: prefix: builtins.any (n: builtins.substring 0 (builtins.stringLength prefix) n == prefix) (names cfg);
  prioOf = cfg: prefix:
    let matches = builtins.filter (p: builtins.substring 0 (builtins.stringLength prefix) (p.name or (toString p)) == prefix) cfg.environment.systemPackages;
    in if matches == [] then null else (builtins.head matches).meta.priority or null;
  standaloneDev = import ./nix/subhost-dev-profile.nix {
    lib = f.inputs.nixpkgs.lib;
    pkgs = {
      cargo = "cargo";
      rustc = "rustc";
      rustfmt = "rustfmt";
      clippy = "clippy";
      git = "git";
      python3 = "python3";
      jq = "jq";
    };
  };
in {
  provider = l1.environment.memoryAllocator.provider;
  l1_uutils = {
    enable = l1.elysian.uutilsCoreutils.enable;
    mode = l1.elysian.uutilsCoreutils.mode;
    findutils = l1.elysian.uutilsCoreutils.enableFindutils;
    diffutils = l1.elysian.uutilsCoreutils.enableDiffutils;
    compat_prio = prioOf l1 "elysian-uutils-compat-bin";
    selfhost_prio = prioOf l1 "elyos-selfhost-core";
  };
  usb_uutils = {
    enable = usb.elysian.uutilsCoreutils.enable;
    mode = usb.elysian.uutilsCoreutils.mode;
    findutils = usb.elysian.uutilsCoreutils.enableFindutils;
    diffutils = usb.elysian.uutilsCoreutils.enableDiffutils;
    compat_prio = prioOf usb "elysian-uutils-compat-bin";
    selfhost_prio = prioOf usb "elyos-selfhost-core";
  };
  desk_uutils = {
    enable = desk.elysian.uutilsCoreutils.enable;
    mode = desk.elysian.uutilsCoreutils.mode;
    findutils = desk.elysian.uutilsCoreutils.enableFindutils;
    diffutils = desk.elysian.uutilsCoreutils.enableDiffutils;
    compat_prio = prioOf desk "elysian-uutils-compat-bin";
    selfhost_prio = prioOf desk "elyos-selfhost-core";
  };
  env_uutils_mode = l1.environment.variables.ELYSIAN_UUTILS_MODE;
  global_uutils_strict = l1.systemd.globalEnvironment.ELYSIAN_UUTILS_STRICT_L1;
  has_selfhost_core = hasPrefix l1 "elyos-selfhost-core";
  has_elyld = hasPrefix l1 "elyld-wrapper";
  has_elyld_ld = hasPrefix l1 "elyld-ld";
  has_elymalloc = hasPrefix l1 "elymalloc-";
  has_probe = hasPrefix l1 "elysia-elyld-probe";
  has_uutils_compat = hasPrefix l1 "elysian-uutils-compat-bin";
  rustflags_x86 = l1.environment.variables.CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS;
  rustflags_arm = l1.environment.variables.CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS;
  nix_cflags_link = l1.environment.variables.NIX_CFLAGS_LINK;
  ld = l1.environment.variables.LD;
  ld_preload = l1.environment.etc."ld-nix.so.preload".text;
  standalone_has_ld = standaloneDev.environment.variables ? LD;
  standalone_has_rustflags = standaloneDev.environment.variables ? CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS;
  standalone_has_cflags = standaloneDev.environment.variables ? NIX_CFLAGS_LINK;
}
"""
        proc = subprocess.run(
            ["nix", "eval", "--json", "--impure", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["provider"], "elymalloc")
        for target, expected_mode in (
            ("l1_uutils", "strict-l1-vm"),
            ("usb_uutils", "elysian-services"),
            ("desk_uutils", "elysian-services"),
        ):
            t = data[target]
            self.assertTrue(t["enable"], target)
            self.assertEqual(t["mode"], expected_mode, target)
            self.assertTrue(t["findutils"], target)
            self.assertTrue(t["diffutils"], target)
            self.assertEqual(t["compat_prio"], -10, target)
            self.assertEqual(t["selfhost_prio"], -5, target)
            self.assertLess(t["compat_prio"], t["selfhost_prio"], target)
        self.assertEqual(data["env_uutils_mode"], "strict-l1-vm")
        self.assertEqual(data["global_uutils_strict"], "1")
        for key in (
            "has_selfhost_core",
            "has_elyld",
            "has_elyld_ld",
            "has_elymalloc",
            "has_probe",
            "has_uutils_compat",
        ):
            self.assertTrue(data[key], f"expected {key}=True in subhost-l1")
        self.assertIn("-C link-arg=-B", data["rustflags_x86"])
        self.assertIn("/ld-prefix", data["rustflags_x86"])
        self.assertEqual(data["rustflags_x86"], data["rustflags_arm"])
        self.assertIn("-B", data["nix_cflags_link"])
        self.assertIn("/ld-prefix", data["nix_cflags_link"])
        self.assertTrue(data["ld"].endswith("/bin/ld"))
        self.assertIn("libmimalloc.so", data["ld_preload"])
        self.assertFalse(data["standalone_has_ld"])
        self.assertFalse(data["standalone_has_rustflags"])
        self.assertFalse(data["standalone_has_cflags"])


if __name__ == "__main__":
    unittest.main()
