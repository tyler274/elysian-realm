"""Contract and evaluation tests for M54.2 (DAB-3461) live PipeWire/JACK module."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PW_MOD = REPO_ROOT / "nix" / "modules" / "elysian-pipewire-live.nix"
DAEMON_BIN = REPO_ROOT / "crates" / "audio" / "elysian-pipewire-daemon" / "src" / "main.rs"
VERUS_PROOF = (
    REPO_ROOT
    / "crates"
    / "audio"
    / "elysian-pipewire-daemon"
    / "proofs"
    / "verus"
    / "m54_2_pipewire_live.rs"
)
LEAN_PROOF = (
    REPO_ROOT
    / "crates"
    / "audio"
    / "elysian-pipewire-daemon"
    / "proofs"
    / "lean"
    / "M54_2PipewireLive.lean"
)
PROOF_MANIFEST = (
    REPO_ROOT / "crates" / "audio" / "elysian-pipewire-daemon" / "proofs" / "manifest.toml"
)


def eval_module_json(expr_body: str) -> dict:
    """Evaluate a pure Nix expression against elysian-pipewire-live.nix using flake nixpkgs."""
    nix_expr = f"""
let
  flake = builtins.getFlake (toString {str(REPO_ROOT)});
  lib = flake.inputs.nixpkgs.lib;
  eval = cfg: lib.evalModules {{
    modules = [
      {str(PW_MOD)}
      ({{ options = {{
            assertions = lib.mkOption {{ type = lib.types.listOf (lib.types.attrsOf lib.types.unspecified); default = []; }};
            environment.variables = lib.mkOption {{ type = lib.types.attrsOf lib.types.str; default = {{}}; }};
            environment.etc = lib.mkOption {{ type = lib.types.attrsOf lib.types.unspecified; default = {{}}; }};
            environment.systemPackages = lib.mkOption {{ type = lib.types.listOf lib.types.unspecified; default = []; }};
            users.groups = lib.mkOption {{ type = lib.types.attrsOf lib.types.unspecified; default = {{}}; }};
            users.users = lib.mkOption {{ type = lib.types.attrsOf lib.types.unspecified; default = {{}}; }};
            systemd.tmpfiles.rules = lib.mkOption {{ type = lib.types.listOf lib.types.str; default = []; }};
            systemd.services = lib.mkOption {{ type = lib.types.attrsOf lib.types.unspecified; default = {{}}; }};
          }};
       }})
      cfg
    ];
  }};
in {expr_body}
"""
    proc = subprocess.run(
        ["nix", "eval", "--impure", "--json", "--expr", nix_expr],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"nix eval failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


class M54PipewireLiveModuleTests(unittest.TestCase):
    """Parser, formatting, and NixOS module evaluation checks for M54.2."""

    def test_required_files_exist(self) -> None:
        for path in (PW_MOD, DAEMON_BIN, VERUS_PROOF, LEAN_PROOF, PROOF_MANIFEST):
            self.assertTrue(path.exists(), f"missing deliverable: {path}")

    def test_nix_parse_and_format(self) -> None:
        parse = subprocess.run(
            ["nix-instantiate", "--parse", str(PW_MOD)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(parse.returncode, 0, f"nix parse failed: {parse.stderr}")
        fmt = subprocess.run(
            ["nixfmt", "--check", str(PW_MOD)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fmt.returncode, 0, f"nixfmt check failed: {fmt.stderr}")

    def test_default_disabled_is_side_effect_free(self) -> None:
        data = eval_module_json(
            """
            let c = (eval { }).config; in {
              enable = c.elysian.pipewireLive.enable;
              env = c.environment.variables;
              etc = c.environment.etc;
              pkgs = c.environment.systemPackages;
              groups = c.users.groups;
              users = c.users.users;
              tmpfiles = c.systemd.tmpfiles.rules;
              services = c.systemd.services;
              assertions = map (a: a.assertion) c.assertions;
            }
            """
        )
        self.assertFalse(data["enable"])
        self.assertEqual(data["env"], {})
        self.assertEqual(data["etc"], {})
        self.assertEqual(data["pkgs"], [])
        self.assertEqual(data["groups"], {})
        self.assertEqual(data["users"], {})
        self.assertEqual(data["tmpfiles"], [])
        self.assertEqual(data["services"], {})
        self.assertEqual(data["assertions"], [])

    def test_enabled_valid_configuration(self) -> None:
        data = eval_module_json(
            """
            let c = (eval {
              elysian.pipewireLive = {
                enable = true;
                runtimeDir = "/run/elysian-pipewire";
                socketName = "pipewire-0";
                sampleRateHz = 96000;
                quantumFrames = 64;
                ringCapacityFrames = 1024;
                maxClients = 32;
                enableJackCompat = true;
                enableZeroCopyRing = true;
              };
            }).config; in {
              env = c.environment.variables;
              user = c.users.users.elysian-pipewire;
              tmpfiles = c.systemd.tmpfiles.rules;
              service = c.systemd.services.elysian-pipewire;
              failed = map (a: a.message) (builtins.filter (a: !a.assertion) c.assertions);
            }
            """
        )
        self.assertEqual(data["failed"], [])
        self.assertTrue(data["user"]["isSystemUser"])
        self.assertEqual(data["user"]["group"], "elysian-pipewire")
        self.assertEqual(data["user"]["extraGroups"], ["audio"])
        self.assertEqual(data["tmpfiles"], ["d /run/elysian-pipewire 0750 elysian-pipewire audio -"])
        svc = data["service"]
        self.assertIn("elysian-pipewire-daemon", svc["serviceConfig"]["ExecStart"])
        self.assertEqual(svc["serviceConfig"]["User"], "elysian-pipewire")
        self.assertEqual(svc["serviceConfig"]["Group"], "audio")
        self.assertTrue(svc["serviceConfig"]["NoNewPrivileges"])
        self.assertEqual(svc["serviceConfig"]["ProtectSystem"], "strict")
        env = data["env"]
        self.assertEqual(env["ELYSIAN_PW_SOCKET_NAME"], "pipewire-0")
        self.assertEqual(env["ELYSIAN_PW_SOCKET_PATH"], "/run/elysian-pipewire/pipewire-0")
        self.assertEqual(env["ELYSIAN_PW_SAMPLE_RATE_HZ"], "96000")
        self.assertEqual(env["ELYSIAN_PW_QUANTUM_FRAMES"], "64")
        self.assertEqual(env["ELYSIAN_PW_RING_CAPACITY_FRAMES"], "1024")
        self.assertEqual(env["ELYSIAN_PW_MAX_CLIENTS"], "32")
        self.assertEqual(env["ELYSIAN_PW_JACK_COMPAT"], "1")
        self.assertEqual(env["ELYSIAN_PW_ZERO_COPY_RING"], "1")

    def test_rejected_invalid_configurations(self) -> None:
        cases = eval_module_json(
            """
            let
              failedFor = opts:
                let c = (eval { elysian.pipewireLive = opts // { enable = true; }; }).config;
                in builtins.length (builtins.filter (a: !a.assertion) c.assertions);
            in {
              badDirRel = failedFor { runtimeDir = "run/pw"; };
              badDirEtc = failedFor { runtimeDir = "/ETC/pw"; };
              badDirTmp = failedFor { runtimeDir = "/tmp"; };
              badDirTmpSub = failedFor { runtimeDir = "/TMP/pw"; };
              badDirVarTmp = failedFor { runtimeDir = "/var/tmp/pw"; };
              badDirHome = failedFor { runtimeDir = "/home/user/pw"; };
              badDirRoot = failedFor { runtimeDir = "/ROOT/pw"; };
              badDirNixStore = failedFor { runtimeDir = "/nix/store/abc-pw"; };
              badDirSlash = failedFor { runtimeDir = "/run/pw/"; };
              badSocketDot = failedFor { socketName = ".pipewire-0"; };
              badSocketDash = failedFor { socketName = "-pipewire-0"; };
              badSocketSlash = failedFor { socketName = "sub/pipewire-0"; };
              badCliNoPkg = failedFor { enableCliSymlinks = true; };
              badPulseSocket = failedFor { enablePulseCompat = true; pulseSocketName = "../bad"; };
              sunPathOverflow = failedFor {
                runtimeDir = "/run/" + builtins.concatStringsSep "" (builtins.genList (_: "a") 95);
                socketName = "pipewire-0";
              };
            }
            """
        )
        for name, count in cases.items():
            self.assertGreaterEqual(count, 1, f"expected assertion failure for {name}")
        allowed = eval_module_json(
            """
            let c = (eval { elysian.pipewireLive = { enable = true; runtimeDir = "/run/tmpfs-audio"; }; }).config;
            in map (a: a.message) (builtins.filter (a: !a.assertion) c.assertions)
            """
        )
        self.assertEqual(allowed, [])


if __name__ == "__main__":
    unittest.main()
