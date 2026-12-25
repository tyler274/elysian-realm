"""Offline NixOS evaluation checks for the three Wave 23Q-2 workstation profiles."""

from __future__ import annotations

import json
import pathlib
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

STUB_OPTIONS = """
{
  options.assertions = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = []; };
  options.boot = lib.mkOption { type = lib.types.attrs; default = {}; };
  options.hardware = lib.mkOption { type = lib.types.attrs; default = {}; };
  options.security = lib.mkOption { type = lib.types.attrs; default = {}; };
  options.services = lib.mkOption { type = lib.types.attrs; default = {}; };
}
"""


def _nix_eval(expr: str) -> object:
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--impure", "--json", "--expr", expr],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


class TestWorkstationProfiles(unittest.TestCase):
    def test_cyrene_reference_and_philia093_recursive_merge(self) -> None:
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          defaultEval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              flake.nixosModules.workstation-cyrene
              ({STUB_OPTIONS})
            ];
          }};
          eval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              flake.nixosModules.workstation-cyrene
              ({STUB_OPTIONS})
              {{
                config.elysian.philia093.settings.menu.timeout = 7;
                config.elysian.philia093.legacyUseSprout = true;
              }}
            ];
          }};
          legacyOptInEval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              flake.nixosModules.workstation-cyrene
              ({STUB_OPTIONS})
              {{
                config.elysian.philia093.enable = false;
                config.elysian.philia093.legacyUseSprout = true;
              }}
            ];
          }};
        in {{
          defaultEnable = defaultEval.config.elysian.philia093.enable;
          defaultFailedAssertions = map (a: a.message) (builtins.filter (a: !(a.assertion)) defaultEval.config.assertions);
          manifest = eval.config.elysian.workstations.cyrene.hardwareManifest;
          timeoutPreserved = eval.config.elysian.philia093.effectiveSettings.menu.timeout;
          preset = eval.config.elysian.philia093.effectiveSettings.menu.theme.preset;
          failedAssertions = map (a: a.message) (builtins.filter (a: !(a.assertion)) eval.config.assertions);
          legacyOptInFailedAssertions = map (a: a.message) (builtins.filter (a: !(a.assertion)) legacyOptInEval.config.assertions);
        }}
        """
        data = _nix_eval(expr)
        self.assertEqual(data["defaultEnable"], True)
        self.assertEqual(data["defaultFailedAssertions"], [])
        self.assertEqual(data["manifest"]["gpu"]["primary"], "NVIDIA GeForce RTX 5090")
        self.assertEqual(data["manifest"]["cpu"]["model"], "AMD Ryzen 9 9950X3D")
        self.assertEqual(data["manifest"]["bootloader"]["defaultEnabled"], False)
        self.assertEqual(data["timeoutPreserved"], 7)
        self.assertEqual(data["preset"], "elysia-crystalline")
        self.assertEqual(len(data["failedAssertions"]), 1)
        self.assertEqual(data["legacyOptInFailedAssertions"], [])

    def test_thinkpad_p16_gen2_manifest(self) -> None:
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          eval = lib.evalModules {{
            modules = [
              flake.nixosModules.workstation-thinkpad-p16-gen2
              ({STUB_OPTIONS})
            ];
          }};
        in eval.config.elysian.workstations.thinkpadP16Gen2.hardwareManifest
        """
        m = _nix_eval(expr)
        self.assertEqual(m["sku"], "21FA002TUS")
        self.assertEqual(m["cpu"]["model"], "Intel Core i7-13700HX")
        self.assertEqual(m["gpu"]["dgpu"]["model"], "NVIDIA RTX 2000 Ada Laptop 8GB GDDR6")
        self.assertEqual(m["gpu"]["primeMode"], "offload")

    def test_surface_arm64_pinned_denali_oled_and_fail_closed(self) -> None:
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          defaultEval = lib.evalModules {{
            modules = [
              flake.nixosModules.workstation-surface-arm64
              ({STUB_OPTIONS})
            ];
          }};
          badEval = lib.evalModules {{
            modules = [
              flake.nixosModules.workstation-surface-arm64
              ({STUB_OPTIONS})
              {{
                config.elysian.workstations.surfaceArm64.enable = true;
                config.elysian.workstations.surfaceArm64.surfaceModel = "unspecified";
                config.elysian.workstations.surfaceArm64.requireModelSpecified = true;
              }}
            ];
          }};
        in {{
          manifest = defaultEval.config.elysian.workstations.surfaceArm64.hardwareManifest;
          failedAssertions = map (a: a.message) (builtins.filter (a: !(a.assertion)) badEval.config.assertions);
        }}
        """
        data = _nix_eval(expr)
        self.assertEqual(data["manifest"]["arch"], "aarch64-linux")
        self.assertEqual(data["manifest"]["model"], "x1e80100-microsoft-denali-oled")
        self.assertEqual(data["manifest"]["bootloader"]["dtb"], "qcom/x1e80100-microsoft-denali-oled.dtb")
        self.assertEqual(data["manifest"]["gpu"]["model"], "Qualcomm Adreno X1-85")
        self.assertEqual(data["manifest"]["gpu"]["kernelDriver"], "crates/drm-msm")
        self.assertEqual(data["manifest"]["display"]["panel"], "samsung,atna30dw01")
        self.assertEqual(data["manifest"]["soc"]["model"], "Qualcomm Snapdragon X Elite X1E80100")
        self.assertEqual(len(data["failedAssertions"]), 1)


if __name__ == "__main__":
    unittest.main()
