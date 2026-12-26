"""Offline Nix evaluation tests for nix/modules/l1-nvme-zfs.nix (DAB-1489)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "l1-nvme-zfs.nix"

STUB_OPTIONS = """
{
  options.assertions = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = []; };
  options.environment.etc = lib.mkOption { type = lib.types.attrs; default = {}; };
  options.environment.systemPackages = lib.mkOption { type = lib.types.listOf lib.types.package; default = []; };
}
"""


def _eval_module(extra_nix: str, projection_nix: str) -> object:
    expr = f"""
    let
      flake = builtins.getFlake "path:{REPO_ROOT}";
      lib = flake.inputs.nixpkgs.lib;
      pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
      eval = lib.evalModules {{
        specialArgs = {{ inherit pkgs; }};
        modules = [
          {MODULE_PATH}
          ({STUB_OPTIONS})
          {{ {extra_nix} }}
        ];
      }};
      failedAssertions = map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);
    in {projection_nix}
    """
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--impure", "--json", "--expr", expr],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"nix eval failed ({proc.returncode}):\n{proc.stderr}")
    return json.loads(proc.stdout)


class TestL1NvmeZfsModule(unittest.TestCase):
    def test_static_hygiene_and_unquoted_escape(self) -> None:
        text = MODULE_PATH.read_text(encoding="utf-8")
        for expected in (
            "options.elysian.l1NvmeZfs",
            "144d:a80a",
            "144d:a80c",
            "0bda:9210",
            "ALLOW-L1-0BDA-9210-PROVISION",
            "MODE=${lib.escapeShellArg cfg.mode}",
        ):
            self.assertIn(expected, text)
        self.assertNotIn('MODE="${lib.escapeShellArg', text)
        self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2013", text)

    def test_default_disabled(self) -> None:
        data = _eval_module(
            "",
            """{
              enable = eval.config.elysian.l1NvmeZfs.enable;
              hasPlan = builtins.hasAttr "elysian-l1-zfs/plan.json" eval.config.environment.etc;
              failedAssertions = failedAssertions;
            }""",
        )
        assert isinstance(data, dict)
        self.assertFalse(data["enable"])
        self.assertFalse(data["hasPlan"])
        self.assertEqual(data["failedAssertions"], [])

    def test_virtual_image_enabled_emits_7_encrypted_children(self) -> None:
        data = _eval_module(
            'elysian.l1NvmeZfs = { enable = true; mode = "virtual-image"; keylocation = "file:///run/keys/l1agents.key"; };',
            """{
              failedAssertions = failedAssertions;
              plan = builtins.fromJSON eval.config.environment.etc."elysian-l1-zfs/plan.json".text;
            }""",
        )
        assert isinstance(data, dict)
        self.assertEqual(data["failedAssertions"], [])
        plan = data["plan"]
        self.assertEqual(plan["poolName"], "l1agents")
        self.assertEqual(plan["ashift"], 12)
        self.assertEqual(plan["encryption"], "aes-256-gcm")
        self.assertEqual(
            plan["children"],
            [
                "l1agents/elysian/work",
                "l1agents/elysian/cache",
                "l1agents/elysian/build",
                "l1agents/elysian/forge",
                "l1agents/elysian/vms",
                "l1agents/elysian/ci",
                "l1agents/elysian/audit",
            ],
        )

    def test_fail_closed_assertions(self) -> None:
        cases = [
            ('elysian.l1NvmeZfs = { enable = true; poolName = "rpool"; };', "protected host pools"),
            ('elysian.l1NvmeZfs = { enable = true; poolName = "agents"; };', "protected host pools"),
            ("elysian.l1NvmeZfs = { enable = true; ashift = 9; };", "between 12 and 16"),
            ("elysian.l1NvmeZfs = { enable = true; encryption = false; };", "encryption must remain true"),
            ('elysian.l1NvmeZfs = { enable = true; keylocation = "file:///tmp/bad.key"; };', "keylocation must be prompt"),
            ('elysian.l1NvmeZfs = { enable = true; virtualImagePath = "/tmp/bad.raw"; };', "/agents/elysian/vms/"),
            ('elysian.l1NvmeZfs = { enable = true; mode = "real-0bda-9210"; targetDeviceId = "144d:a80a"; };', "denylisted host-storage"),
            ('elysian.l1NvmeZfs = { enable = true; mode = "real-0bda-9210"; };', "ALLOW-L1-0BDA-9210-PROVISION"),
        ]
        for snippet, expected in cases:
            data = _eval_module(snippet, "{ failedAssertions = failedAssertions; }")
            assert isinstance(data, dict)
            joined = " | ".join(data["failedAssertions"])
            self.assertIn(expected, joined, f"missing '{expected}' in {joined}")

    def test_real_0bda_9210_with_sentinel_passes(self) -> None:
        data = _eval_module(
            'elysian.l1NvmeZfs = { enable = true; mode = "real-0bda-9210"; targetDeviceId = "0bda:9210"; allowRealDeviceSentinel = "ALLOW-L1-0BDA-9210-PROVISION"; };',
            "{ failedAssertions = failedAssertions; }",
        )
        assert isinstance(data, dict)
        self.assertEqual(data["failedAssertions"], [])


if __name__ == "__main__":
    unittest.main()
