"""Contract tests for M45.12 Track A (DAB-1914): formal toolchain in L0/L1 dev environments."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
DEV_ENV_MOD = REPO_ROOT / "nix" / "modules" / "elysian-dev-env.nix"
SUBHOST_DEV = REPO_ROOT / "nix" / "subhost-dev-profile.nix"
FLAKE_NIX = REPO_ROOT / "flake.nix"


class M4512FormalDevEnvTests(unittest.TestCase):
    """Static and live Nix eval invariants for M45.12 Track A (DAB-1914)."""

    def test_nix_parse_succeeds(self) -> None:
        if shutil.which("nix-instantiate") is None:
            self.skipTest("nix-instantiate unavailable")
        for path in (DEV_ENV_MOD, SUBHOST_DEV, FLAKE_NIX):
            proc = subprocess.run(
                ["nix-instantiate", "--parse", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode, 0, f"nix parse failed for {path}: {proc.stderr}"
            )

    def test_static_module_and_flake_wiring(self) -> None:
        dev_env = DEV_ENV_MOD.read_text(encoding="utf-8")
        self.assertIn("../formal-toolchain/toolchain.nix", dev_env)
        self.assertIn("enableFormalToolchain = lib.mkOption", dev_env)
        self.assertIn("default = true;", dev_env)
        self.assertIn("formalToolchain.packages", dev_env)
        self.assertIn("pkgs.z3", dev_env)
        self.assertIn("pkgs.python3", dev_env)
        self.assertIn("lib.optional (pkgs ? jaq) pkgs.jaq", dev_env)
        # L0 host stays on GNU coreutils (no uutils wiring in elysian-dev-env.nix).
        self.assertNotIn("uutilsCoreutils", dev_env)

        subhost_dev = SUBHOST_DEV.read_text(encoding="utf-8")
        self.assertIn("pkgs.lean4", subhost_dev)
        self.assertIn("pkgs.z3", subhost_dev)
        self.assertIn("pkgs.jaq", subhost_dev)
        self.assertIn("jq", subhost_dev)

        flake_text = FLAKE_NIX.read_text(encoding="utf-8")
        devshell_block = flake_text.split("devShells.${system}.default =", 1)[1].split(
            "checks.${system} =", 1
        )[0]
        self.assertIn("z3", devshell_block)
        self.assertIn("formalToolchain.packages", devshell_block)
        self.assertIn("jaq", devshell_block)

    def test_live_nix_eval_formal_toolchain_across_surfaces(self) -> None:
        if shutil.which("nix") is None:
            self.skipTest("nix unavailable")

        expr = r"""
let
  f = builtins.getFlake (toString ./.);
  pkgs = import f.inputs.nixpkgs { system = "x86_64-linux"; config.allowUnfree = true; };
  lib = pkgs.lib;
  names = xs: map (p: p.name or (toString p)) xs;
  hasPrefix = xs: prefix: builtins.any (n: builtins.substring 0 (builtins.stringLength prefix) n == prefix) (names xs);
  evalDevEnv = enableFormal: f.inputs.nixpkgs.lib.nixosSystem {
    system = "x86_64-linux";
    modules = [
      ./nix/modules/elysian-dev-env.nix
      {
        services.elysianDevEnv = {
          enable = true;
          enableFormalToolchain = enableFormal;
        };
        system.stateVersion = "25.11";
      }
    ];
  };
  onPkgs = (evalDevEnv true).config.environment.systemPackages;
  offPkgs = (evalDevEnv false).config.environment.systemPackages;
  l1Pkgs = f.nixosConfigurations.subhost-l1.config.environment.systemPackages;
  shellPkgs = f.devShells.x86_64-linux.default.nativeBuildInputs;
  hasJaq = pkgs ? jaq;
in {
  inherit hasJaq;
  l0_on = {
    lean4 = hasPrefix onPkgs "lean4-";
    jq = hasPrefix onPkgs "jq-";
    z3 = hasPrefix onPkgs "z3-";
    python3 = hasPrefix onPkgs "python3-";
    jaq = hasPrefix onPkgs "jaq-";
  };
  l0_off_no_lean4 = !(hasPrefix offPkgs "lean4-");
  l0_off_no_z3 = !(hasPrefix offPkgs "z3-");
  l0_off_no_jaq = !(hasPrefix offPkgs "jaq-");
  l1 = {
    lean4 = hasPrefix l1Pkgs "lean4-";
    jq = hasPrefix l1Pkgs "jq-";
    z3 = hasPrefix l1Pkgs "z3-";
    python3 = hasPrefix l1Pkgs "python3-";
    jaq = hasPrefix l1Pkgs "jaq-";
  };
  devshell = {
    lean4 = hasPrefix shellPkgs "lean4-";
    jq = hasPrefix shellPkgs "jq-";
    z3 = hasPrefix shellPkgs "z3-";
    python3 = hasPrefix shellPkgs "python3-";
    jaq = hasPrefix shellPkgs "jaq-";
  };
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
        self.assertTrue(data["l0_off_no_lean4"])
        self.assertTrue(data["l0_off_no_z3"])
        self.assertTrue(data["l0_off_no_jaq"])
        for surface in ("l0_on", "l1", "devshell"):
            for tool in ("lean4", "jq", "z3", "python3"):
                self.assertTrue(data[surface][tool], f"{surface} missing {tool}")
            if data["hasJaq"]:
                self.assertTrue(data[surface]["jaq"], f"{surface} missing jaq")


if __name__ == "__main__":
    unittest.main()
