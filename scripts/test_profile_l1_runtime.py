#!/usr/bin/env python3
"""Offline unit tests for scripts/profile-l1-runtime.py."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from io import StringIO

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "profile-l1-runtime.py"
SPEC = importlib.util.spec_from_file_location("profile_l1_runtime", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


SAMPLE_RAW = {
    "uname": "Elysia elysian-subhost-l1 0.9.0 x86_64",
    "systemd_analyze": "Startup finished in 1.200s (kernel) + 2.350s (userspace) = 3.550s\n",
    "systemd_blame": "1.120s systemd-journald.service\n412ms dbus.service\n",
    "systemctl_failed": "logrotate.service loaded failed failed Rotate log files\n",
    "proc_meminfo": (
        "MemTotal:       16384000 kB\n"
        "MemFree:         8192000 kB\n"
        "MemAvailable:   12000000 kB\n"
        "SwapTotal:       4194304 kB\n"
        "SwapFree:        4194304 kB\n"
    ),
    "proc_vmstat": "pgfault 12345\npgmajfault 7\npgpgin 400\npgpgout 200\npswpin 0\npswpout 0\n",
    "proc_stat": (
        "cpu  1000 50 300 9000 20 10 5 0 0 0\n"
        "intr 54321 0 1 2\n"
        "ctxt 98765\n"
        "processes 420\n"
        "procs_running 2\n"
        "procs_blocked 0\n"
    ),
    "proc_mounts": (
        "/dev/vda2 / ext4 rw,relatime 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec 0 0\n"
        "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
    ),
    "vfs_microbench": '{"getpid_avg_ns": 145.5, "stat_proc_avg_ns": 820.0}\n',
}


def _run_cli(argv: list[str], *, runner=None) -> tuple[int, str, str]:
    old_out, old_err = sys.stdout, sys.stderr
    buf_out, buf_err = StringIO(), StringIO()
    try:
        sys.stdout, sys.stderr = buf_out, buf_err
        code = MOD.main(argv, runner=runner) if runner is not None else MOD.main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return code, buf_out.getvalue(), buf_err.getvalue()


class ProfileL1RuntimeTests(unittest.TestCase):
    def test_parsers_extract_expected_fields(self) -> None:
        bt = MOD.parse_systemd_analyze(SAMPLE_RAW["systemd_analyze"])
        self.assertEqual(bt["status"], "ok")
        self.assertEqual(bt["phases_ms"]["kernel"], 1200.0)
        self.assertEqual(bt["phases_ms"]["userspace"], 2350.0)
        self.assertEqual(bt["total_ms"], 3550.0)

        blame = MOD.parse_systemd_blame(SAMPLE_RAW["systemd_blame"])
        self.assertEqual(len(blame), 2)
        self.assertEqual(blame[1], {"unit": "dbus.service", "duration_ms": 412.0})

        failed = MOD.parse_systemctl_failed(SAMPLE_RAW["systemctl_failed"])
        self.assertEqual(failed["status"], "degraded")
        self.assertEqual(failed["failed_count"], 1)
        self.assertEqual(failed["failed_units"], ["logrotate.service"])

        mem = MOD.parse_proc_meminfo(SAMPLE_RAW["proc_meminfo"])
        self.assertEqual(mem["MemTotal"], 16384000)
        self.assertEqual(mem["SwapTotal"], 4194304)

        vm = MOD.parse_proc_vmstat(SAMPLE_RAW["proc_vmstat"])
        self.assertEqual(vm["pgfault"], 12345)
        self.assertEqual(vm["pgmajfault"], 7)

        st = MOD.parse_proc_stat(SAMPLE_RAW["proc_stat"])
        self.assertEqual(st["cpu_jiffies"]["idle"], 9000)
        self.assertEqual(st["counters"]["intr"], 54321)
        self.assertEqual(st["counters"]["ctxt"], 98765)

        mnt = MOD.parse_proc_mounts(SAMPLE_RAW["proc_mounts"])
        self.assertEqual(mnt["ext4_count"], 1)
        self.assertEqual(mnt["ext4_ro_count"], 0)
        self.assertEqual(mnt["mount_count"], 3)

    def test_dry_run_emits_pending_live_with_no_fabricated_numbers(self) -> None:
        code, out, err = _run_cli(["--dry-run"])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["provenance"], "dry_run")
        self.assertEqual(report["status"], "PendingLive")
        self.assertIsNone(report["boot_timing"]["total_ms"])
        self.assertIsNone(report["failed_services"]["failed_count"])
        self.assertEqual(report["meminfo_kb"], {})
        self.assertIsNone(report["vfs_microbench"]["getpid_avg_ns"])

    def test_unreachable_skips_gracefully_and_strict_exits_2(self) -> None:
        def failing_runner(argv, env, timeout):
            return subprocess.CompletedProcess(argv, 255, b"", b"Connection refused")

        code, out, err = _run_cli([], runner=failing_runner)
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["status"], "unreachable")
        self.assertIsNone(report["boot_timing"]["total_ms"])

        strict_code, strict_out, _ = _run_cli(["--strict"], runner=failing_runner)
        self.assertEqual(strict_code, 2)
        self.assertEqual(json.loads(strict_out)["status"], "unreachable")

    def test_live_mock_runner_uses_non_interactive_dev_env_ssh_without_sudo(self) -> None:
        seen_argv: list[list[str]] = []
        seen_env: list[dict[str, str]] = []

        def mock_runner(argv, env, timeout):
            seen_argv.append(argv)
            seen_env.append(env)
            remote_cmd = argv[-1]
            if MOD.PING_MARKER in remote_cmd:
                return subprocess.CompletedProcess(argv, 0, f"{MOD.PING_MARKER}\n".encode(), b"")
            for key, cmd in MOD.PROBE_COMMANDS.items():
                if remote_cmd == cmd:
                    return subprocess.CompletedProcess(argv, 0, SAMPLE_RAW[key].encode(), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"unexpected cmd")

        code, out, err = _run_cli(
            ["--port", "2222", "--user", "elysian", "--agent-sock", "/run/user/1000/elysian-dev-ssh-agent.sock"],
            runner=mock_runner,
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["provenance"], "live_probe")
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["boot_timing"]["total_ms"], 3550.0)
        self.assertEqual(report["vfs_microbench"]["getpid_avg_ns"], 145.5)

        for argv, env in zip(seen_argv, seen_env):
            self.assertEqual(argv[0], "elysian-dev-env")
            self.assertEqual(argv[1], "ssh")
            self.assertNotIn("sudo", argv)
            self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
            self.assertEqual(env["SSH_AUTH_SOCK"], "/run/user/1000/elysian-dev-ssh-agent.sock")

    def test_offline_fixture_markdown_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = pathlib.Path(td) / "snap.json"
            fx.write_text(json.dumps(SAMPLE_RAW), encoding="utf-8")

            code, out, err = _run_cli(["--offline-fixture", str(fx), "--format", "markdown"])
            self.assertEqual(code, 0, err)
            self.assertIn("# L1 Runtime Profile Report", out)
            self.assertIn("3550.0", out)
            self.assertIn("145.5", out)

            out_file = pathlib.Path(td) / "report.json"
            code, _, err = _run_cli(["--offline-fixture", str(fx), "--output", str(out_file)])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["provenance"], "offline_fixture")

            sym_fx = pathlib.Path(td) / "sym_snap.json"
            os.symlink(fx, sym_fx)
            code, _, _ = _run_cli(["--offline-fixture", str(sym_fx)])
            self.assertEqual(code, 2)

            sym_out = pathlib.Path(td) / "sym_out.json"
            os.symlink(out_file, sym_out)
            code, _, _ = _run_cli(["--dry-run", "--output", str(sym_out)])
            self.assertEqual(code, 2)

    def test_failed_systemctl_probe_and_non_dict_microbench_return_error(self) -> None:
        def partial_fail_runner(argv, env, timeout):
            remote_cmd = argv[-1]
            if MOD.PING_MARKER in remote_cmd:
                return subprocess.CompletedProcess(argv, 0, f"{MOD.PING_MARKER}\n".encode(), b"")
            if remote_cmd == MOD.PROBE_COMMANDS["systemctl_failed"]:
                return subprocess.CompletedProcess(argv, 1, b"", b"ssh failed")
            for key, cmd in MOD.PROBE_COMMANDS.items():
                if remote_cmd == cmd:
                    return subprocess.CompletedProcess(argv, 0, SAMPLE_RAW[key].encode(), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"unexpected cmd")

        code, out, err = _run_cli([], runner=partial_fail_runner)
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertIn("systemctl_failed", report["probe_errors"])
        self.assertEqual(report["failed_services"]["status"], "error")
        self.assertIsNone(report["failed_services"]["failed_count"])

        for bad in ("[1, 2, 3]", '"scalar"', "not-json"):
            parsed = MOD.parse_vfs_microbench(bad)
            self.assertEqual(parsed["status"], "error")
            self.assertIsNone(parsed["getpid_avg_ns"])
            self.assertIsNone(parsed["stat_proc_avg_ns"])


if __name__ == "__main__":
    unittest.main()
