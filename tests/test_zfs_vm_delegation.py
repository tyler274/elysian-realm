#!/usr/bin/env python3
"""Offline syntax and policy assertion tests for nix/modules/zfs-vm-delegation.nix."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "zfs-vm-delegation.nix"


class ZfsVmDelegationModuleTests(unittest.TestCase):
    def test_module_static_policy_tokens(self) -> None:
        text = MODULE_PATH.read_text(encoding="utf-8")
        for token in (
            "agents/elysian/cache",
            "agents/elysian/src",
            "agents/elysian/ci",
            "agents/elysian/forge",
            "agents/elysian/vms",
            "rpool",
            ".zfs",
            "keylocation",
            "no_root_squash",
            "root_squash",
            "rw-clone",
            "lib.mkEnableOption",
        ):
            self.assertIn(token, text, f"missing required policy token: {token}")
        self.assertNotIn("\u2014", text, "em dash forbidden")
        self.assertNotIn("/etc/nixos/secrets", text)

    def test_nix_instantiate_parse(self) -> None:
        if shutil.which("nix-instantiate") is None:
            self.skipTest("nix-instantiate not on PATH")
        proc = subprocess.run(
            ["nix-instantiate", "--parse", str(MODULE_PATH)],
            check=False,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


    def test_eval_modules_fail_closed(self) -> None:
        if shutil.which("nix-instantiate") is None:
            self.skipTest("nix-instantiate not on PATH")
        expr = f"""
let
  pkgs = import <nixpkgs> {{}};
  lib = pkgs.lib;
  mod = import {MODULE_PATH};
  evalCfg = cfg:
    let
      res = lib.evalModules {{
        modules = [
          {{ _module.args = {{ inherit pkgs; }}; }}
          {{
            options.assertions = lib.mkOption {{
              type = lib.types.listOf lib.types.unspecified;
              default = [];
            }};
            options.environment.systemPackages = lib.mkOption {{
              type = lib.types.listOf lib.types.unspecified;
              default = [];
            }};
            options.services.nfs.server = {{
              enable = lib.mkOption {{ type = lib.types.bool; default = false; }};
              exports = lib.mkOption {{ type = lib.types.str; default = ""; }};
            }};
          }}
          mod
          cfg
        ];
      }};
    in builtins.length (builtins.filter (a: !a.assertion) res.config.assertions);
  defaultEnabled =
    (lib.evalModules {{
      modules = [
        {{ _module.args = {{ inherit pkgs; }}; }}
        {{
          options.assertions = lib.mkOption {{
            type = lib.types.listOf lib.types.unspecified;
            default = [];
          }};
          options.environment.systemPackages = lib.mkOption {{
            type = lib.types.listOf lib.types.unspecified;
            default = [];
          }};
          options.services.nfs.server = {{
            enable = lib.mkOption {{ type = lib.types.bool; default = false; }};
            exports = lib.mkOption {{ type = lib.types.str; default = ""; }};
          }};
        }}
        mod
      ];
    }}).config.services.elysianZfsVmDelegation.enable;
  mkNfs = e: {{
    services.elysianZfsVmDelegation = {{
      enable = true;
      exports = [ ({{ transport = "nfsv42"; }} // e) ];
    }};
  }};
  badDatasets = [
    "agents/elysian/ci/x 0.0.0.0/0(rw,no_root_squash) #"
    "agents/elysian/ci/./x"
    "agents/elysian/ci/../boot"
    "agents/elysian/ci//x"
    "agents/elysian/ci/x/"
    "agents/elysian/ci/%2e%2e/boot"
    "agents/elysian/ci/.zfs/snapshot"
    "agents/elysian/vms/master.key"
    "rpool/nixos"
    "agents/elysian/ci/x(rw)"
    "agents/elysian/ci/x#comment"
  ];
  badCidrs = [
    "10.28.0.0/24(rw,no_root_squash) 0.0.0.0/0 #"
    "0.0.0.0/0"
    "*"
    "10.28.0.0/0"
    "10.28.0.0/33"
    "010.28.0.0/24"
    "256.0.0.1/32"
    "::/0"
    "fd00:::1/64"
    "fd00::1/129"
    "10.28.0.1/32,10.28.0.2/32"
    "10.28.0.1/32 # comment"
  ];
  badOpts = [
    "ro,root_squash,x) 0.0.0.0/0(rw,no_root_squash) #"
    "ro,no_root_squash"
    "ro,sync"
    "rw,root_squash"
    "ro,rw,root_squash"
    "ro,my_root_squash"
    "ro, root_squash"
    "ro,root_squash "
    "ro,root_squash,,sync"
    "ro,root_squash,anonuid=0"
    "ro,root_squash,anongid=0"
    "ro,root_squash,anonuid=00"
    "ro,root_squash,anongid=000"
  ];
in {{
  inherit defaultEnabled;
  validVirtiofsFailed = evalCfg {{
    services.elysianZfsVmDelegation = {{
      enable = true;
      exports = [ {{
        dataset = "agents/elysian/cache";
        mode = "ro";
        transport = "virtiofs";
        virtiofsTag = "elysian_cache_ro";
      }} ];
    }};
  }};
  validNfsIpv4Failed = evalCfg (mkNfs {{
    dataset = "agents/elysian/cache";
    mode = "ro";
    clientCidr = "10.28.0.0/24";
    nfsOptions = "ro,sync,root_squash,anonuid=1000,anongid=1000,no_subtree_check";
  }});
  validNfsIpv6Failed = evalCfg (mkNfs {{
    dataset = "agents/elysian/ci/runner-1";
    mode = "rw-clone";
    clientCidr = "fd00:28::/64";
    nfsOptions = "rw,sync,root_squash,no_subtree_check";
  }});
  baseCasRwFailed = evalCfg {{
    services.elysianZfsVmDelegation = {{
      enable = true;
      exports = [ {{
        dataset = "agents/elysian/cache";
        mode = "rw-clone";
        transport = "virtiofs";
        virtiofsTag = "bad_rw";
      }} ];
    }};
  }};
  acceptedBadDatasets = builtins.filter (d: evalCfg (mkNfs {{ dataset = d; mode = "ro"; }}) == 0) badDatasets;
  acceptedBadCidrs = builtins.filter (c: evalCfg (mkNfs {{ dataset = "agents/elysian/ci/r1"; mode = "ro"; clientCidr = c; }}) == 0) badCidrs;
  acceptedBadOpts = builtins.filter (o: evalCfg (mkNfs {{ dataset = "agents/elysian/ci/r1"; mode = "ro"; nfsOptions = o; }}) == 0) badOpts;
}}
"""
        proc = subprocess.run(
            ["nix-instantiate", "--eval", "--strict", "--json", "-E", expr],
            check=False,
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertFalse(data["defaultEnabled"])
        self.assertEqual(data["validVirtiofsFailed"], 0)
        self.assertEqual(data["validNfsIpv4Failed"], 0)
        self.assertEqual(data["validNfsIpv6Failed"], 0)
        self.assertGreaterEqual(data["baseCasRwFailed"], 1)
        self.assertEqual(data["acceptedBadDatasets"], [])
        self.assertEqual(data["acceptedBadCidrs"], [])
        self.assertEqual(data["acceptedBadOpts"], [])


if __name__ == "__main__":
    unittest.main()
