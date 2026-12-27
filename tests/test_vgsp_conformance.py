#!/usr/bin/env python3
"""Offline validator for tests/vgsp-conformance-baseline.json and nix/modules/elysian-vgsp.nix."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE_PATH = REPO_ROOT / "tests" / "vgsp-conformance-baseline.json"
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "elysian-vgsp.nix"

EXPECTED_SCENARIOS = [
    "slice_4g_6x_packing_budget",
    "slice_8g_plus_12g_budget",
    "cross_tenant_handle_isolation",
    "default_deny_rpc_allowlist",
    "gmmu_pte_writable_without_present_rejected",
    "non_display_class_and_storage_denied",
    "flr_required_and_fault_absorbing",
    "rtx_4090_opt_in_and_restore_armed_gate",
]


class TestVgspConformanceAndModule(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = BASELINE_PATH.read_text(encoding="utf-8")
        self.data = json.loads(self.raw)

    def test_baseline_schema_and_non_regression(self) -> None:
        self.assertEqual(self.data["schema"], "vgsp-conformance-baseline/v1")
        self.assertEqual(self.data["ticket"], "DAB-1833")
        self.assertEqual(self.data["crate"], "elysian-vgsp-ctl")
        self.assertEqual(self.data["license"], "MIT OR Apache-2.0")
        self.assertEqual(self.data["total"], 8)
        self.assertEqual(self.data["passed"], 8)
        self.assertEqual(self.data["pass_bps"], 10000)
        names = [s["name"] for s in self.data["mock_gsp_scenarios"]]
        self.assertEqual(names, EXPECTED_SCENARIOS)
        for s in self.data["mock_gsp_scenarios"]:
            self.assertEqual(s["status"], "passed")

    def test_hardening_rules_and_hardware_honesty(self) -> None:
        rules = self.data["hardening_rules"]
        self.assertTrue(rules["gmmu_writable_requires_present"])
        self.assertTrue(rules["mediated_attach_requires_display_class"])
        self.assertEqual(set(rules["blocked_pci_ids"]), {"144d:a80a", "144d:a80c"})
        self.assertEqual(set(rules["blocked_pools"]), {"rpool"})
        self.assertEqual(set(rules["blocked_mounts"]), {"/boot"})
        self.assertTrue(rules["rtx_4090_requires_opt_in_and_restore_armed"])
        hw = self.data["physical_hardware"]["rtx_4090_10de_2684_mediated_passthrough"]
        self.assertEqual(hw["status"], "hardware_blocked")
        self.assertEqual(hw["ref"], "DAB-638")

    def test_sanitized_zero_secrets_or_legacy_names(self) -> None:
        for path in (BASELINE_PATH, MODULE_PATH):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text)
            self.assertNotIn("\u2013", text)
            self.assertIsNone(re.search(r"coda", text, re.I))
            self.assertIsNone(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text))

    def test_nix_module_parses_and_enforces_assertions(self) -> None:
        parse = subprocess.run(
            ["nix-instantiate", "--parse", str(MODULE_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(parse.returncode, 0, parse.stderr)

        expr = f"""
        let
          flake = builtins.getFlake {json.dumps(str(REPO_ROOT))};
          lib = flake.inputs.nixpkgs.lib;
          eval = cfg:
            let
              res = lib.evalModules {{
                modules = [
                  {{
                    options.assertions = lib.mkOption {{ type = lib.types.listOf lib.types.unspecified; default = [ ]; }};
                    options.environment.etc = lib.mkOption {{ type = lib.types.attrs; default = {{}}; }};
                  }}
                  {str(MODULE_PATH)}
                  {{ elysian.vgsp = cfg; }}
                ];
              }};
            in
            map (a: a.message) (builtins.filter (a: !a.assertion) res.config.assertions);
        in {{
          defaultDisabled = eval {{}};
          validOptIn = eval {{
            enable = true;
            profile = "8G";
            maxInstances = 2;
            hostReserveMiB = 4096;
            optInMediated = true;
            hostRestoreArmed = true;
            deviceIds = [ "10de:2684" ];
          }};
          blocksNvme = builtins.length (eval {{ enable = true; deviceIds = [ "144D:A80A" ]; optInMediated = true; hostRestoreArmed = true; }}) > 0;
          blocksRpool = builtins.length (eval {{ enable = true; backingPool = "RPOOL/root"; }}) > 0;
          blocksBoot = builtins.length (eval {{ enable = true; backingMount = "/BOOT/efi"; }}) > 0;
          blocksRtxWithoutRestore = builtins.length (eval {{ enable = true; deviceIds = [ "10de:2684" ]; optInMediated = true; hostRestoreArmed = false; }}) > 0;
          blocksBudgetOverflow = builtins.length (eval {{ enable = true; profile = "12G"; maxInstances = 2; hostReserveMiB = 4096; }}) > 0;
          blocksUnsafeStateDir = builtins.length (eval {{ enable = true; stateDir = "/tmp/vgsp"; }}) > 0;
        }}
        """
        proc = subprocess.run(
            [
                "nix",
                "eval",
                "--option",
                "allow-import-from-derivation",
                "false",
                "--no-write-lock-file",
                "--impure",
                "--json",
                "--expr",
                expr,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["defaultDisabled"], [])
        self.assertEqual(res["validOptIn"], [])
        for key in (
            "blocksNvme",
            "blocksRpool",
            "blocksBoot",
            "blocksRtxWithoutRestore",
            "blocksBudgetOverflow",
            "blocksUnsafeStateDir",
        ):
            self.assertTrue(res[key], f"expected {key} to fail assertion")


if __name__ == "__main__":
    unittest.main()
