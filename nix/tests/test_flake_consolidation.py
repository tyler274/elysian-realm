"""Offline tests for Wave 82A (DAB-1487) consolidated NixOS modules and zero-leak checks."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
RUNNER_NIX = REPO_ROOT / "nix" / "modules" / "elyos-github-runners.nix"

ALLOWED_REPOS = [
    "tyler274/Elysia",
    "tyler274/elysian-realm",
    "tyler274/PhiLia093",
    "tyler274/ElyLD",
    "tyler274/ElyMalloc",
    "tyler274/nixos",
]


def _nix_eval(expr: str) -> object:
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--impure", "--json", "--expr", expr],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def _extract_runner_gate() -> str:
    nix_text = RUNNER_NIX.read_text(encoding="utf-8")
    match = re.search(r"preJobGateSource = ''\n(.*?)\n  '';", nix_text, re.DOTALL)
    if not match:
        raise AssertionError("preJobGateSource not found in nix/modules/elyos-github-runners.nix")
    body = textwrap.dedent(match.group(1))
    body = body.replace("#!${pkgs.python3}/bin/python3", "#!/usr/bin/env python3")
    body = body.replace("${builtins.toJSON allowedRepos}", json.dumps(ALLOWED_REPOS))
    body = body.replace("${builtins.toJSON cfg.allowedActor}", json.dumps("tyler274"))
    return body


class TestFlakeConsolidation(unittest.TestCase):
    def test_flake_exports_all_consolidated_modules(self) -> None:
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
        in {{
          modules = builtins.attrNames flake.nixosModules;
          overlays = builtins.attrNames flake.overlays;
        }}
        """
        data = _nix_eval(expr)
        for name in (
            "live-usb",
            "cyrene-live-iso-ai",
            "elysian-agent-sandbox",
            "elyos-github-runners",
            "elysian-scheduler",
            "rustc-elymalloc",
            "agents-pool",
            "world-rebuild",
            "nfsRdmaExport",
            "l1NvmeZfs",
            "l1SelfhostedCi",
            "mediaDrmHdcp",
            "kdeBranding",
            "zedElyos",
        ):
            self.assertIn(name, data["modules"])
        self.assertIn("rustc-elymalloc", data["overlays"])

    def test_consolidated_modules_eval_matrix(self) -> None:
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
        in import ./nix/tests/flake_consolidation_eval.nix {{
          nixpkgs = flake.inputs.nixpkgs;
        }}
        """
        data = _nix_eval(expr)
        self.assertEqual(data["sandbox"]["default_enable"], False)
        self.assertEqual(data["sandbox"]["default_expose_daemon"], False)
        self.assertEqual(data["sandbox"]["enabled_failures"], [])
        self.assertEqual(data["sandbox"]["enabled_has_spool_1733"], True)
        self.assertEqual(data["sandbox"]["bad_root_rejected"], True)
        self.assertEqual(data["sandbox"]["bad_spool_rejected"], True)
        self.assertEqual(data["sandbox"]["bad_cache_rejected"], True)

        self.assertEqual(data["runners"]["default_enable"], False)
        self.assertEqual(data["runners"]["default_gpu"], False)
        self.assertEqual(data["runners"]["default_token_null"], True)
        self.assertEqual(data["runners"]["missing_token_rejected"], True)
        self.assertEqual(data["runners"]["enabled_failures"], [])
        self.assertEqual(data["runners"]["foreign_repo_rejected"], True)
        self.assertEqual(data["runners"]["bad_workdir_rejected"], True)

        self.assertEqual(data["scheduler"]["default_enable"], False)
        self.assertEqual(data["scheduler"]["rt_valid_failures"], [])
        self.assertEqual(data["scheduler"]["rt_valid_has_isolcpus"], True)
        self.assertEqual(data["scheduler"]["rt_no_cpus_rejected"], True)
        self.assertEqual(data["scheduler"]["rt_sched_ext_rejected"], True)

        self.assertEqual(data["rustc_elymalloc"]["default_enable"], False)
        self.assertEqual(data["rustc_elymalloc"]["default_overlays_empty"], True)
        self.assertEqual(data["rustc_elymalloc"]["missing_input_rejected"], True)
        self.assertEqual(data["rustc_elymalloc"]["enabled_failures"], [])
        self.assertEqual(data["rustc_elymalloc"]["enabled_overlay_count"], 1)

        self.assertEqual(data["agents_pool"]["default_enable"], False)
        self.assertEqual(data["agents_pool"]["default_disk_null"], True)
        self.assertEqual(data["agents_pool"]["default_key_null"], True)
        self.assertEqual(data["agents_pool"]["missing_required_rejected"], True)
        self.assertEqual(data["agents_pool"]["alias_enabled_failures"], [])
        self.assertEqual(data["agents_pool"]["bad_mount_rejected"], True)

        self.assertEqual(data["world_rebuild"]["default_enable"], False)
        self.assertEqual(data["world_rebuild"]["default_use_ccache"], False)
        self.assertEqual(data["world_rebuild"]["alias_enabled_failures"], [])
        self.assertEqual(data["world_rebuild"]["alias_arch"], "znver5")
        self.assertEqual(data["world_rebuild"]["forbidden_rejected"], True)

        self.assertEqual(data["live_iso_ai"]["default_enable"], False)
        self.assertEqual(data["live_iso_ai"]["enabled_failures"], [])
        self.assertEqual(data["live_iso_ai"]["enabled_brltty"], True)
        self.assertEqual(data["live_iso_ai"]["enabled_speechd"], True)
        self.assertEqual(data["live_iso_ai"]["enabled_offline_env"], "1")
        self.assertEqual(data["live_iso_ai"]["bad_ollama_rejected"], True)
        self.assertEqual(data["live_iso_ai"]["bad_guard_rejected"], True)

    def test_github_runner_pre_job_gate_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            gate = tmp / "gate.py"
            gate.write_text(_extract_runner_gate(), encoding="utf-8")
            event = tmp / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "head": {"repo": {"full_name": "attacker/Elysia"}},
                            "user": {"login": "tyler274"},
                        },
                        "sender": {"login": "tyler274"},
                    }
                ),
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, "-B", str(gate)],
                env={
                    "GITHUB_REPOSITORY": "tyler274/Elysia",
                    "GITHUB_ACTOR": "tyler274",
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_EVENT_PATH": str(event),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("fork_pr_denied", res.stderr)

            event.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "head": {"repo": {"full_name": "tyler274/Elysia"}},
                            "user": {"login": "tyler274"},
                        },
                        "sender": {"login": "tyler274"},
                    }
                ),
                encoding="utf-8",
            )
            ok = subprocess.run(
                [sys.executable, "-B", str(gate)],
                env={
                    "GITHUB_REPOSITORY": "tyler274/Elysia",
                    "GITHUB_ACTOR": "tyler274",
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_EVENT_PATH": str(event),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_zero_leak_closure_guard(self) -> None:
        res = subprocess.run(
            ["cargo", "run", "--offline", "-p", "xtask", "--", "check-flake-no-leaks"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
