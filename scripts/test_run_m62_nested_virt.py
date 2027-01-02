#!/usr/bin/env python3
"""Unit tests for scripts/run-m62-nested-virt.py (M62.4, DAB-3491)."""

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
SCRIPT_PATH = REPO_ROOT / "scripts" / "run-m62-nested-virt.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("run_m62_nested_virt", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class TestM62NestedVirtRunner(unittest.TestCase):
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
                "elysian-nested-virt-oracle",
                "elysian-fault-lab",
                "elysian-nested-overhead-bench",
                "elysian-cutover-gate",
                "elysian-cutover-preflight",
            ],
        )
        self.assertTrue(MOD.DEFAULT_WORK_DIR.startswith("/agents/elysian/host/tmp/"))
        self.assertTrue(MOD.DEFAULT_DISK_PATH.startswith("/agents/elysian/vms/"))

    def test_plan_and_dry_run_emit_exact_workspace_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "plan.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = MOD.main(
                    [
                        "run",
                        "--dry-run",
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
            self.assertTrue(report["dry_run"])
            self.assertEqual(report["mode"], "plan")
            self.assertEqual(report["counts"]["suites_total"], 5)
            self.assertEqual(report["counts"]["suites_planned"], 5)
            self.assertEqual(report["counts"]["steps_failed"], 0)
            by_id = {s["id"]: s for s in report["suites"]}
            for pkg in (
                "elysian-nested-virt-oracle",
                "elysian-fault-lab",
                "elysian-nested-overhead-bench",
                "elysian-cutover-gate",
                "elysian-cutover-preflight",
            ):
                crate_step = next(
                    st for st in by_id[pkg]["steps"] if st["name"].endswith("-crate-test")
                )
                self.assertIn("--locked", crate_step["argv"])
                self.assertIn(pkg, crate_step["argv"])
                names = [st["name"] for st in by_id[pkg]["steps"]]
                self.assertTrue(any(n.endswith("-miri") for n in names))
                self.assertTrue(any(n.endswith("-loom") for n in names))
                self.assertTrue(any(n.endswith("-kani") for n in names))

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
                    "elysian-cutover-gate",
                ]
            )
            self.assertEqual(rc, 2)

    def test_rejects_bad_cli_and_confinement_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(MOD.main(["plan", "--suite", "nonexistent"]), 2)
            self.assertEqual(MOD.main(["plan", "--timeout-secs", "0"]), 2)
            self.assertEqual(MOD.main(["plan", "--timeout-secs", "9999"]), 2)
            self.assertEqual(MOD.main(["plan", "--max-budget", "0"]), 2)
            self.assertEqual(MOD.main(["plan", "--max-budget", "2000"]), 2)
            self.assertEqual(MOD.main(["plan", "--work-dir", "/tmp/../etc/nixos/bad"]), 2)
            self.assertEqual(MOD.main(["plan", "--work-dir", "/etc/nixos/m62"]), 2)
            self.assertEqual(MOD.main(["plan", "--out", "/boot/m62.json"]), 2)
            self.assertEqual(MOD.main(["plan", "--disk", "/tmp/evil.qcow2"]), 2)
            self.assertEqual(
                MOD.main(["plan", "--disk", "/agents/elysian/vms/../etc/passwd"]), 2
            )
            self.assertEqual(MOD.main(["plan", "--disk", "/agents/elysian/vms/"]), 2)
            self.assertEqual(MOD.main(["plan", "--l1-kernel", str(Path(td) / "vmlinuz")]), 2)
            target = Path(td) / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(target)
            self.assertEqual(MOD.main(["plan", "--out", str(link)]), 2)
            self.assertEqual(MOD.main(["plan", "--serial-log", str(link)]), 2)
            self.assertEqual(
                MOD.main(["plan", "--serial-log", str(target), "--l1-kernel", str(target), "--l1-initrd", str(target)]),
                2,
            )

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
            self.assertGreaterEqual(report["counts"]["steps_passed"], 7)
            self.assertGreater(report["counts"]["steps_skipped"], 0)
            by_id = {s["id"]: s for s in report["suites"]}
            nvirt_steps = {st["name"]: st["status"] for st in by_id["elysian-nested-virt-oracle"]["steps"]}
            self.assertEqual(nvirt_steps["nvirt-oracle-plan"], "pass")
            self.assertEqual(nvirt_steps["nvirt-oracle-probe-host"], "pass")
            self.assertEqual(nvirt_steps["nvirt-oracle-unittest"], "pass")
            self.assertEqual(nvirt_steps["nvirt-oracle-live-l2"], "skipped:no-l1-guest-image")
            self.assertEqual(nvirt_steps["nvirt-crate-test"], "skipped:requires-cargo-toolchain")
            lab_steps = {st["name"]: st["status"] for st in by_id["elysian-fault-lab"]["steps"]}
            self.assertEqual(lab_steps["fault-lab-baseline"], "pass")
            self.assertEqual(lab_steps["fault-lab-probe"], "pass")
            self.assertEqual(lab_steps["fault-lab-plan"], "pass")
            self.assertEqual(lab_steps["fault-lab-unittest"], "pass")
            self.assertEqual(lab_steps["fault-lab-crate-test"], "skipped:requires-cargo-toolchain")
            self.assertEqual(
                by_id["elysian-cutover-gate"]["status"],
                "skipped:requires-cargo-toolchain",
            )
            self.assertEqual(
                by_id["elysian-cutover-preflight"]["status"],
                "skipped:requires-cargo-toolchain",
            )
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

    def test_run_mode_handles_pass_fail_timeout_and_live_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            fake_cargo = Path(td) / "cargo"
            fake_cargo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_cargo.chmod(fake_cargo.stat().st_mode | stat.S_IXUSR)
            fake_kernel = Path(td) / "vmlinuz"
            fake_kernel.write_bytes(b"k")
            fake_initrd = Path(td) / "initrd.img"
            fake_initrd.write_bytes(b"i")

            calls: list[list[str]] = []

            def fake_run(argv, **kwargs):
                calls.append(list(argv))
                self.assertFalse(kwargs.get("shell"))
                self.assertEqual(kwargs["env"]["LC_ALL"], "C")
                self.assertTrue(kwargs["env"]["TMPDIR"].startswith(str(work_dir)))
                rc = 2 if len(argv) >= 6 and argv[5] in ("probe-host", "run") else 0
                return subprocess.CompletedProcess(argv, rc, stdout="ok", stderr="")

            with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
                report, rc = MOD.execute_mode(
                    "run",
                    REPO_ROOT,
                    work_dir,
                    MOD.ALLOWED_SUITES,
                    cargo_bin=str(fake_cargo),
                    l1_kernel=str(fake_kernel),
                    l1_initrd=str(fake_initrd),
                    vendor="amd",
                    allow_tcg=True,
                    with_formal=True,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(report["counts"]["suites_passed"], 5)
            self.assertTrue(any("--l1-kernel" in c and "--allow-tcg" in c for c in calls))

            def fake_timeout(argv, **kwargs):
                raise subprocess.TimeoutExpired(argv, timeout=1, output="part", stderr="hung")

            with mock.patch.object(MOD.subprocess, "run", side_effect=fake_timeout):
                report, rc = MOD.execute_mode(
                    "run",
                    REPO_ROOT,
                    work_dir,
                    ("elysian-cutover-gate",),
                    cargo_bin=str(fake_cargo),
                    timeout_secs=1,
                )
            self.assertEqual(rc, 1)
            self.assertEqual(report["suites"][0]["status"], "fail")
            self.assertEqual(report["suites"][0]["steps"][0]["reason"], "timeout")

    def test_run_mode_reports_missing_cargo_and_serial_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            report, rc = MOD.execute_mode(
                "run",
                REPO_ROOT,
                work_dir,
                ("elysian-nested-overhead-bench",),
                cargo_bin="definitely-missing-cargo-bin-xyz",
                strict=True,
            )
            self.assertEqual(rc, 2)
            self.assertEqual(
                report["suites"][0]["status"],
                "skipped:requires-cargo-toolchain",
            )

            serial = Path(td) / "serial.log"
            serial.write_text("booting\n", encoding="utf-8")
            plan_report, plan_rc = MOD.execute_mode(
                "plan",
                REPO_ROOT,
                work_dir,
                ("elysian-nested-virt-oracle",),
                serial_log=str(serial),
            )
            self.assertEqual(plan_rc, 0)
            names = [st["name"] for st in plan_report["suites"][0]["steps"]]
            self.assertIn("nvirt-oracle-validate-serial", names)


if __name__ == "__main__":
    unittest.main()
