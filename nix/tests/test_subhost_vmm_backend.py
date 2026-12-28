#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Nix module evaluation tests for services.elysianSubhostVm.backend (DAB-1947)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "elysian-subhost-vm.nix"


def _nix_bin() -> str | None:
    return shutil.which("nix") or shutil.which("nix-instantiate")


def _eval_module(extra_cfg_nix: str) -> dict:
    expr = f"""
let
  pkgs = import <nixpkgs> {{}};
  lib = pkgs.lib;
  mod = import {MODULE_PATH};
  fakeVmm = pkgs.writeShellScriptBin "elysian-vmm" ''
    exit 0
  '';
  fakeDevEnv = pkgs.writeShellScriptBin "elysian-dev-env" ''
    exit 0
  '';
  evaled = lib.evalModules {{
    modules = [
      {{
        options = {{
          boot.extraModprobeConfig = lib.mkOption {{ type = lib.types.str; default = ""; }};
          boot.zfs.package = lib.mkOption {{ type = lib.types.package; default = pkgs.coreutils; }};
          users.groups = lib.mkOption {{ type = lib.types.attrsOf lib.types.attrs; default = {{}}; }};
          users.users = lib.mkOption {{ type = lib.types.attrsOf lib.types.attrs; default = {{}}; }};
          security.polkit.enable = lib.mkOption {{ type = lib.types.bool; default = false; }};
          security.polkit.extraConfig = lib.mkOption {{ type = lib.types.str; default = ""; }};
          systemd.tmpfiles.rules = lib.mkOption {{ type = lib.types.listOf lib.types.str; default = []; }};
          systemd.services = lib.mkOption {{ type = lib.types.attrsOf lib.types.attrs; default = {{}}; }};
          environment.systemPackages = lib.mkOption {{ type = lib.types.listOf lib.types.package; default = []; }};
          assertions = lib.mkOption {{
            type = lib.types.listOf (lib.types.submodule {{
              options = {{
                assertion = lib.mkOption {{ type = lib.types.bool; }};
                message = lib.mkOption {{ type = lib.types.str; }};
              }};
            }});
            default = [];
          }};
        }};
        config = {{ _module.args = {{ inherit pkgs; }}; }};
      }}
      mod
      ({{ config, ... }}: {{
        services.elysianSubhostVm = {{
          enable = true;
          logging.collectorPackage = fakeDevEnv;
          {extra_cfg_nix}
        }};
      }})
    ];
  }};
  failed = map (a: a.message) (builtins.filter (a: !a.assertion) evaled.config.assertions);
  vmSvc = evaled.config.systemd.services.elysian-subhost-vm;
in {{
  backend = evaled.config.services.elysianSubhostVm.backend;
  execStart = vmSvc.serviceConfig.ExecStart;
  description = vmSvc.description;
  hasLogd = builtins.hasAttr "elysian-subhost-logd" evaled.config.systemd.services;
  failedAssertions = failed;
}}
"""
    env = os.environ.copy()
    env.setdefault("TMPDIR", "/agents/elysian/host/tmp")
    cmd = ["nix-instantiate", "--eval", "--strict", "--json", "-E", expr]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


class SubhostVmmBackendTests(unittest.TestCase):
    def test_module_static_invariants(self) -> None:
        text = MODULE_PATH.read_text(encoding="utf-8")
        self.assertIn("144d:a80a", text)
        self.assertIn("144d:a80c", text)
        self.assertIn("rollback -r", text)
        self.assertIn("elysian-subhost-logd", text)
        self.assertIn("elysian-vmm", text)

    def test_nix_eval_backends_and_assertions(self) -> None:
        if not shutil.which("nix-instantiate"):
            self.skipTest("nix-instantiate not available")

        # Default backend preserves QEMU fallback and #406 logd service.
        default_res = _eval_module("")
        self.assertEqual(default_res["backend"], "qemu")
        self.assertIn("qemu-system-", default_res["execStart"])
        self.assertTrue(default_res["hasLogd"])
        self.assertEqual(default_res["failedAssertions"], [])

        # Opt-in pure-Rust elysian-vmm backend wires RPC socket + auth token file.
        vmm_res = _eval_module(
            """
            backend = "elysian-vmm";
            elysianVmmPackage = fakeVmm;
            rpcSocketPath = "/run/elysian-subhost/vmm-rpc.sock";
            rpcAuthTokenFile = "/run/elysian-subhost/rpc.token";
            """
        )
        self.assertEqual(vmm_res["backend"], "elysian-vmm")
        self.assertIn("/bin/elysian-vmm", vmm_res["execStart"])
        self.assertIn("--run-rpc", vmm_res["execStart"])
        self.assertIn("--rpc-socket", vmm_res["execStart"])
        self.assertIn("--auth-token-file", vmm_res["execStart"])
        self.assertTrue(vmm_res["hasLogd"])
        self.assertEqual(vmm_res["failedAssertions"], [])

        # Missing elysianVmmPackage or rpcAuthTokenFile fails closed.
        missing_res = _eval_module('backend = "elysian-vmm";')
        joined = "\n".join(missing_res["failedAssertions"])
        self.assertIn("elysianVmmPackage", joined)
        self.assertIn("rpcAuthTokenFile", joined)

        # Bad rpcSocketPath and /nix/store token file fail closed.
        bad_paths = _eval_module(
            """
            backend = "elysian-vmm";
            elysianVmmPackage = fakeVmm;
            rpcSocketPath = "/tmp/escape.sock";
            rpcAuthTokenFile = "/nix/store/bad-token";
            """
        )
        joined_paths = "\n".join(bad_paths["failedAssertions"])
        self.assertIn("rpcSocketPath", joined_paths)
        self.assertIn("rpcAuthTokenFile", joined_paths)

        # M28.6 denied PCI IDs remain rejected on elysian-vmm backend.
        denied_pci = _eval_module(
            """
            backend = "elysian-vmm";
            elysianVmmPackage = fakeVmm;
            rpcAuthTokenFile = "/run/elysian-subhost/rpc.token";
            hardwarePassthrough.enable = true;
            hardwarePassthrough.pciIds = [ "144d:a80a" "144d:a80c" ];
            """
        )
        self.assertTrue(
            any("144d:a80a" in msg for msg in denied_pci["failedAssertions"]),
            denied_pci["failedAssertions"],
        )


if __name__ == "__main__":
    unittest.main()
