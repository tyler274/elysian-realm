#!/usr/bin/env python3
"""Unit tests for scripts/run-m62-conformance.py (M62.1, DAB-3488)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "run-m62-conformance.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("run_m62_conformance", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class TestM62ConformanceRunner(unittest.TestCase):
    def test_list_covers_all_five_suites_in_order(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = MOD.main(["list", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["schema"], MOD.SCHEMA)
        ids = [s["id"] for s in data["suites"]]
        self.assertEqual(
            ids,
            [
                "elysian-uutils-conformance",
                "elysian-relibc-verify",
                "elysian-libc-oracle",
                "elygit-tap-harness",
                "elysian-dev-qa",
            ],
        )
        self.assertTrue(MOD.DEFAULT_WORK_DIR.startswith("/agents/elysian/host/tmp/"))

    def test_plan_validates_paths_and_emits_exact_workspace_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "plan.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = MOD.main(
                    [
                        "plan",
                        "--repo-root",
                        str(REPO_ROOT),
                        "--work-dir",
                        str(Path(td) / "work"),
                        "--with-formal",
                        "--out",
                        str(out_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            report = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(report["counts"]["suites_total"], 5)
            self.assertEqual(report["counts"]["suites_planned"], 5)
            self.assertEqual(report["counts"]["steps_failed"], 0)
            by_id = {s["id"]: s for s in report["suites"]}
            # Standalone workspaces must not receive --locked (no standalone Cargo.lock).
            relibc_argv = by_id["elysian-relibc-verify"]["steps"][0]["argv"]
            self.assertNotIn("--locked", relibc_argv)
            uutils_test = by_id["elysian-uutils-conformance"]["steps"][1]["argv"]
            self.assertNotIn("--locked", uutils_test)
            # Root-workspace members must receive --locked and -p <pkg>.
            elygit_test = by_id["elygit-tap-harness"]["steps"][1]["argv"]
            self.assertIn("--locked", elygit_test)
            self.assertIn("elygit-tap-harness", elygit_test)
            dev_qa_test = by_id["elysian-dev-qa"]["steps"][0]["argv"]
            self.assertIn("--locked", dev_qa_test)
            self.assertIn("elysian-dev-qa", dev_qa_test)
            # Formal flag adds Miri/Loom/Kani steps.
            relibc_names = [st["name"] for st in by_id["elysian-relibc-verify"]["steps"]]
            self.assertIn("relibc-verify-miri", relibc_names)
            self.assertIn("relibc-verify-loom", relibc_names)
            self.assertIn("relibc-verify-kani", relibc_names)

    def test_plan_fails_closed_on_missing_suite_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td) / "repo"
            fake_root.mkdir()
            rc = MOD.main(
                [
                    "plan",
                    "--repo-root",
                    str(fake_root),
                    "--work-dir",
                    str(Path(td) / "work"),
                    "--suite",
                    "elysian-libc-oracle",
                ]
            )
            self.assertEqual(rc, 2)

    def test_rejects_bad_cli_and_confinement_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(MOD.main(["plan", "--suite", "nonexistent"]), 2)
            self.assertEqual(MOD.main(["plan", "--timeout-secs", "0"]), 2)
            self.assertEqual(MOD.main(["plan", "--timeout-secs", "9999"]), 2)
            self.assertEqual(MOD.main(["plan", "--work-dir", "/tmp/../etc/nixos/bad"]), 2)
            self.assertEqual(MOD.main(["plan", "--work-dir", "/etc/nixos/m62"]), 2)
            self.assertEqual(MOD.main(["plan", "--out", "/boot/m62.json"]), 2)
            target = Path(td) / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(target)
            self.assertEqual(MOD.main(["plan", "--out", str(link)]), 2)

    def test_rejects_intermediate_symlink_work_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "sym"
            link_dir.symlink_to(real_dir)
            rc = MOD.main(["plan", "--work-dir", str(link_dir / "nested")])
            self.assertEqual(rc, 2)

    def test_self_test_runs_real_offline_python_suites_without_fake_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            out_path = Path(td) / "self-test.json"
            rc = MOD.main(
                [
                    "self-test",
                    "--repo-root",
                    str(REPO_ROOT),
                    "--work-dir",
                    str(work_dir),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            report = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(report["counts"]["steps_failed"], 0)
            self.assertGreaterEqual(report["counts"]["steps_passed"], 4)
            self.assertGreater(report["counts"]["steps_skipped"], 0)
            by_id = {s["id"]: s for s in report["suites"]}
            self.assertEqual(by_id["elysian-libc-oracle"]["status"], "pass")
            self.assertEqual(
                by_id["elysian-relibc-verify"]["status"],
                "skipped:requires-cargo-toolchain",
            )
            self.assertEqual(
                by_id["elygit-tap-harness"]["status"],
                "skipped:requires-cargo-toolchain",
            )
            self.assertEqual(
                by_id["elysian-dev-qa"]["status"],
                "skipped:requires-cargo-toolchain",
            )
            # --strict turns skipped cargo steps into exit 2.
            rc_strict = MOD.main(
                [
                    "self-test",
                    "--repo-root",
                    str(REPO_ROOT),
                    "--work-dir",
                    str(work_dir),
                    "--strict",
                ]
            )
            self.assertEqual(rc_strict, 2)

    def test_run_mode_handles_pass_fail_timeout_and_optional_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            fake_cargo = Path(td) / "cargo"
            fake_cargo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_cargo.chmod(fake_cargo.stat().st_mode | stat.S_IXUSR)
            fake_elygit = Path(td) / "elygit"
            fake_elygit.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_elygit.chmod(fake_elygit.stat().st_mode | stat.S_IXUSR)
            fake_baseline = Path(td) / "uutils-base.json"
            fake_baseline.write_text("{}", encoding="utf-8")

            calls: list[list[str]] = []

            def fake_run(argv, **kwargs):
                calls.append(list(argv))
                self.assertFalse(kwargs.get("shell"))
                self.assertEqual(kwargs["env"]["LC_ALL"], "C")
                self.assertTrue(kwargs["env"]["TMPDIR"].startswith(str(work_dir)))
                rc = 2 if len(argv) >= 6 and argv[5] == "plan" else 0
                return subprocess.CompletedProcess(argv, rc, stdout="ok", stderr="")

            with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
                report, rc = MOD.execute_mode(
                    "run",
                    REPO_ROOT,
                    work_dir,
                    MOD.ALLOWED_SUITES,
                    cargo_bin=str(fake_cargo),
                    elygit_bin=str(fake_elygit),
                    uutils_baseline=str(fake_baseline),
                    with_formal=True,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(report["counts"]["suites_passed"], 5)
            self.assertTrue(any("--run-posix-suites" in c for c in calls))
            self.assertTrue(any("--baseline" in c and str(fake_baseline) in c for c in calls))

            def fake_timeout(argv, **kwargs):
                raise subprocess.TimeoutExpired(argv, timeout=1, output="part", stderr="hung")

            with mock.patch.object(MOD.subprocess, "run", side_effect=fake_timeout):
                report, rc = MOD.execute_mode(
                    "run",
                    REPO_ROOT,
                    work_dir,
                    ("elysian-dev-qa",),
                    cargo_bin=str(fake_cargo),
                    timeout_secs=1,
                )
            self.assertEqual(rc, 1)
            self.assertEqual(report["suites"][0]["status"], "fail")
            self.assertEqual(report["suites"][0]["steps"][0]["reason"], "timeout")

    def test_run_mode_reports_missing_cargo_honestly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            report, rc = MOD.execute_mode(
                "run",
                REPO_ROOT,
                work_dir,
                ("elysian-relibc-verify",),
                cargo_bin="definitely-missing-cargo-bin-xyz",
                strict=True,
            )
            self.assertEqual(rc, 2)
            self.assertEqual(
                report["suites"][0]["status"],
                "skipped:requires-cargo-toolchain",
            )


if __name__ == "__main__":
    unittest.main()
