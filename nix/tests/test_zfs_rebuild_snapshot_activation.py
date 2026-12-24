#!/usr/bin/env python3
"""Unit tests for `zfs_rebuild_snapshot_activation.py`.

These run without nix, root, or a real pool. They pin the sandbox rewriting, the
stub `zfs`, and the failure detection that the integration run depends on.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zfs_rebuild_snapshot_activation as harness  # noqa: E402

CLI = "/nix/store/0123456789abcdefghijklmnopqrstuv-elysian-zfs-rollback-0.1.0/bin/elysian-zfs-rollback"
SNIPPET = (
    "export PATH=\"/nix/store/0123456789abcdefghijklmnopqrstuv-zfs-user-2.4.5/bin:$PATH\"\n"
    "sys_path=\"$(readlink -f /run/current-system)\"\n"
    "gen_link=\"$(readlink /nix/var/nix/profiles/system)\"\n"
    f"{CLI} snapshot --dataset rpool/nixos/root --prefix elysian-rebuild --apply\n"
)


class RewriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="zfs-test-"))
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.script = self.tmp / "cli.py"
        self.script.write_text("# stub\n", encoding="utf-8")

    def test_rewrite_points_every_path_at_the_sandbox(self) -> None:
        text = harness.rewrite_snippet(
            SNIPPET, sandbox=self.tmp / "sbx", cli_script=self.script, bin_dir=self.bin_dir
        )
        self.assertIn(f"{sys.executable} -B {self.script}", text)
        self.assertIn(str(self.tmp / "sbx" / "profiles" / "system"), text)
        self.assertIn(str(self.tmp / "sbx" / "current-system"), text)
        self.assertNotIn("/nix/store/0123456789abcdefghijklmnopqrstuv-zfs-user-2.4.5/bin", text)
        self.assertNotIn("elysian-zfs-rollback-0.1.0/bin", text)

    def test_rewrite_requires_one_cli_call(self) -> None:
        with self.assertRaises(harness.HarnessError):
            harness.rewrite_snippet(
                "echo no cli here\n",
                sandbox=self.tmp,
                cli_script=self.script,
                bin_dir=self.bin_dir,
            )


class StubZfsTests(unittest.TestCase):
    def test_snapshot_and_destroy_round_trip(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="zfs-stub-"))
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        state_path = tmp / "state.json"
        state = harness.build_state()
        harness.write_fake_zfs(bin_dir, state_path, state)

        env = {"PATH": str(bin_dir), "FAKE_ZFS_STATE": str(state_path)}

        def zfs(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(bin_dir / "zfs"), *args], capture_output=True, text=True, env=env, check=False
            )

        listed = zfs("list", "-H", "-p", "-t", "snapshot", "-o", "name", "rpool/nixos/root")
        self.assertEqual(listed.returncode, 0)
        self.assertIn("autosnap_2026-12-21_08:00:02_hourly", listed.stdout)

        created = zfs("snapshot", "rpool/nixos/root@elysian-rebuild-gen-3-20260101-000000")
        self.assertEqual(created.returncode, 0)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertIn(
            "rpool/nixos/root@elysian-rebuild-gen-3-20260101-000000", state["snapshots"]
        )

        destroyed = zfs("destroy", "rpool/nixos/root@elysian-rebuild-gen-3-20260101-000000")
        self.assertEqual(destroyed.returncode, 0)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertNotIn(
            "rpool/nixos/root@elysian-rebuild-gen-3-20260101-000000", state["snapshots"]
        )


class FailureDetectionTests(unittest.TestCase):
    def test_missing_sed_fails_the_activation_status(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="zfs-sed-"))
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        state_path = tmp / "state.json"
        harness.write_fake_zfs(bin_dir, state_path, harness.build_state())

        snippet = "gen=\"$(printf '%s' system-7-link | sed -n 's/^-//p')\"\n"
        proc, status = harness.run_snippet(snippet, bin_dir=bin_dir, state_path=state_path)
        self.assertEqual(status, 1)
        self.assertIn("sed: command not found", proc.stderr)

    def test_prune_check_fails_without_destroys(self) -> None:
        proc = subprocess.CompletedProcess(
            args=["bash"], returncode=0, stdout="HARNESS_LOCALSTATUS=0\n", stderr=""
        )
        checks = harness.check_report(
            "snippet",
            proc,
            0,
            {"datasets": list(harness.DATASETS), "snapshots": {}, "calls": []},
        )
        by_name = {check["name"]: check["status"] for check in checks}
        self.assertEqual(by_name["prune_ran"], "fail")
        self.assertEqual(by_name["snapshot_created_per_dataset"], "fail")
        self.assertEqual(by_name["activation_exit_status"], "pass")


if __name__ == "__main__":
    unittest.main()
