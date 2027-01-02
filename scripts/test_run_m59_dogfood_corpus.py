#!/usr/bin/env python3
"""Unit tests for scripts/run-m59-dogfood-corpus.py (DAB-3472, M59.3)."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "run-m59-dogfood-corpus.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_m59_dogfood_corpus", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_runner()


class TestM59DogfoodCorpusRunner(unittest.TestCase):
    def test_inventory_and_plan_paths_exist(self) -> None:
        self.assertEqual(len(MOD.SUITES), 5)
        plan = MOD.make_plan(ROOT, MOD.SUITES, MOD.DEFAULT_WORK_DIR, None, sys.executable)
        self.assertEqual(plan["schema"], MOD.SCHEMA)
        self.assertEqual(plan["missing_paths"], [])
        self.assertEqual(plan["mode2_external"], "skipped_absent")
        for entry in plan["suites"]:
            self.assertEqual(entry["live_l1_l2"], "PendingLive")
            for cmd in entry["commands"]:
                self.assertIsInstance(cmd, list)
                self.assertTrue(all(isinstance(arg, str) for arg in cmd))

    def test_validate_passes_on_repo_baselines(self) -> None:
        self.assertEqual(MOD.run_self_test(ROOT, sys.executable), MOD.EXIT_PASS)
        win = MOD.validate_suite(
            ROOT, MOD.SUITE_BY_NAME["win-gdk-compat"], sys.executable, 60, MOD.DEFAULT_WORK_DIR
        )
        self.assertEqual(win["mode1_offline"], "pass")
        self.assertEqual(win["mode2_external"], "skipped_absent")
        self.assertEqual(win["live_l1_l2"], "PendingLive")
        self.assertEqual(win["silicon_hardware"], "hardware-blocked: DAB-638")

    def test_run_dry_run_and_strict_mode(self) -> None:
        report, code = MOD.run_suites(
            ROOT,
            MOD.SUITES,
            MOD.DEFAULT_WORK_DIR,
            60,
            None,
            dry_run=True,
            strict=True,
            python_bin=sys.executable,
        )
        self.assertEqual(code, MOD.EXIT_PASS)
        self.assertTrue(report["dry_run"])
        for entry in report["suites"]:
            self.assertEqual(entry["status"], "dry_run")
            self.assertEqual(entry["mode2_external"], "skipped_absent")

        # Without dry-run and with external corpus absent, --strict returns EXIT_INCOMPLETE (2).
        _, strict_code = MOD.run_suites(
            ROOT,
            [MOD.SUITE_BY_NAME["cross-os-ux-perf"]],
            MOD.DEFAULT_WORK_DIR,
            60,
            None,
            dry_run=False,
            strict=True,
            python_bin=sys.executable,
        )
        self.assertEqual(strict_code, MOD.EXIT_INCOMPLETE)

    def test_confinement_rejects_bad_paths_and_symlinks(self) -> None:
        bad_paths = (
            "",
            "relative/path",
            "/boot",
            "/boot/efi",
            "/etc/nixos/configuration.nix",
            "/efi/loader",
            "/var/lib/sbctl/keys",
            "/dev/sdd1",
            "/rpool/safe",
            "/agents/elysian/host/tmp/../escape",
            "/agents/elysian/host/tmp//dup",
            "/agents/elysian/host/tmp/./dot",
            "/agents/elysian/host/tmp/sub/.",
            "/agents/elysian/host/tmp/bad\x00name",
            "/agents/elysian/host/tmp/bad\\slash",
        )
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(MOD.RunnerError):
                    MOD.validate_confined_path(bad, "test-path")

        self.assertEqual(
            MOD.validate_confined_path(MOD.DEFAULT_WORK_DIR, "work-dir"),
            MOD.DEFAULT_WORK_DIR,
        )

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real"
            target.mkdir()
            link = Path(tmp) / "link"
            link.symlink_to(target)
            with self.assertRaises(MOD.RunnerError):
                MOD.validate_confined_path(str(link), "symlink")
            with self.assertRaises(MOD.RunnerError):
                MOD.validate_confined_path(str(link / "child"), "symlink-child")

    def test_timeout_and_suite_validation(self) -> None:
        self.assertEqual(MOD.validate_timeout(1), 1)
        self.assertEqual(MOD.validate_timeout(7200), 7200)
        for bad in (0, -5, 7201, True):
            with self.assertRaises(MOD.RunnerError):
                MOD.validate_timeout(bad)
        with self.assertRaises(MOD.RunnerError):
            MOD.select_suites(["does-not-exist"])
        self.assertEqual(len(MOD.select_suites(["win-gdk-compat", "win-gdk-compat"])), 1)

    def test_env_sanitization_drops_secrets(self) -> None:
        env = MOD.build_sanitized_env(
            MOD.DEFAULT_WORK_DIR,
            base_env={
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "GITHUB_TOKEN": "should-not-leak",
                "OPENAI_API_KEY": "should-not-leak",
                "AWS_SECRET_ACCESS_KEY": "should-not-leak",
                "SSH_AUTH_SOCK": "/tmp/agent.sock",
            },
        )
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertEqual(env["TMPDIR"], MOD.DEFAULT_WORK_DIR)
        self.assertEqual(env["HOME"], MOD.DEFAULT_WORK_DIR)
        self.assertEqual(env["CARGO_TARGET_DIR"], f"{MOD.DEFAULT_WORK_DIR}/target")
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")

    def test_negative_baseline_tampering_fails_closed(self) -> None:
        win = json.loads((ROOT / "tests/win-gdk-oracle-baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(MOD.validate_win_gdk_baseline(win), [])
        bad_win = copy.deepcopy(win)
        bad_win["mode2_external"]["network_isolated"] = False
        self.assertTrue(MOD.validate_win_gdk_baseline(bad_win))
        bad_win2 = copy.deepcopy(win)
        bad_win2["mode1_synthetic"]["check_count"] = 7
        self.assertTrue(MOD.validate_win_gdk_baseline(bad_win2))

        hoyo = json.loads(
            (ROOT / "tests/hoyoverse-win-compat-baseline.json").read_text(encoding="utf-8")
        )
        self.assertEqual(MOD.validate_hoyoverse_baseline(hoyo), [])
        bad_hoyo = copy.deepcopy(hoyo)
        bad_hoyo["anti_cheat_bypass"] = True
        self.assertTrue(MOD.validate_hoyoverse_baseline(bad_hoyo))
        bad_hoyo2 = copy.deepcopy(hoyo)
        bad_hoyo2["gpl3_aagl_code_copied"] = True
        self.assertTrue(MOD.validate_hoyoverse_baseline(bad_hoyo2))

        corpus = json.loads(
            (ROOT / "tests/cross-os-app-corpus-baseline.json").read_text(encoding="utf-8")
        )
        self.assertEqual(MOD.validate_corpus_baseline(corpus), [])
        bad_corpus = copy.deepcopy(corpus)
        bad_corpus["mode2_external_release_runner"]["default_opt_in"] = True
        self.assertTrue(MOD.validate_corpus_baseline(bad_corpus))

        ux = json.loads((ROOT / "tests/cross-os-ux-perf-baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(MOD.validate_ux_perf_baseline(ux), [])
        bad_ux = copy.deepcopy(ux)
        bad_ux["live_l1_l2_status"] = "passed"
        self.assertTrue(MOD.validate_ux_perf_baseline(bad_ux))
        bad_ux2 = copy.deepcopy(ux)
        bad_ux2["in_tree_third_party_binaries"] = 1
        self.assertTrue(MOD.validate_ux_perf_baseline(bad_ux2))

        shadow = json.loads((ROOT / "tests/shadow-dogfood-parity.json").read_text(encoding="utf-8"))
        self.assertEqual(MOD.validate_shadow_parity_baseline(shadow), [])
        bad_shadow = copy.deepcopy(shadow)
        bad_shadow["outbound_writes_allowed"] = True
        self.assertTrue(MOD.validate_shadow_parity_baseline(bad_shadow))
        bad_shadow2 = copy.deepcopy(shadow)
        bad_shadow2["outbound_writes_executed"] = 1
        self.assertTrue(MOD.validate_shadow_parity_baseline(bad_shadow2))

    def test_run_cmd_argv_rejects_nul_and_truncates_output(self) -> None:
        env = MOD.build_sanitized_env(MOD.DEFAULT_WORK_DIR)
        with self.assertRaises(MOD.RunnerError):
            MOD.run_cmd_argv(["echo", "bad\x00arg"], ROOT, 5, env)
        res = MOD.run_cmd_argv(
            [sys.executable, "-c", "print('A' * 20000)"],
            ROOT,
            10,
            env,
        )
        self.assertEqual(res["returncode"], 0)
        self.assertIn("[truncated]", res["stdout"])

    def test_cli_error_codes(self) -> None:
        self.assertEqual(MOD.main(["plan", "--suite", "nonexistent"]), MOD.EXIT_INCOMPLETE)
        self.assertEqual(MOD.main(["plan", "--work-dir", "/boot/efi"]), MOD.EXIT_INCOMPLETE)
        self.assertEqual(MOD.main(["validate", "--timeout", "0"]), MOD.EXIT_INCOMPLETE)
        self.assertEqual(MOD.main(["list", "--json"]), MOD.EXIT_PASS)

    def test_no_shell_or_hygiene_violations_in_deliverables(self) -> None:
        files = [
            ROOT / "scripts/run-m59-dogfood-corpus.py",
            ROOT / "docs/verification/m59-dogfood-corpus-plan.md",
        ]
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash in {path}")
            self.assertNotIn("\u2013", text, f"en dash in {path}")
            self.assertIsNone(re.search(r"shell\s*=\s*True", text), f"shell=True in {path}")
            self.assertNotIn("os.system(", text, f"os.system in {path}")
            self.assertNotIn("eval(", text, f"eval( in {path}")
            self.assertIsNone(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text))


if __name__ == "__main__":
    unittest.main()
