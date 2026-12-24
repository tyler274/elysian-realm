#!/usr/bin/env python3
"""Unit tests for zfs_rebuild_snapshots.py (no real ZFS pool touched)."""

from __future__ import annotations

import datetime as dt
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zfs_rebuild_snapshots as zrs  # noqa: E402


def _tsv_row(
    full_name: str,
    creation: int,
    referenced: int = 1024,
    gen: str = "-",
    system: str = "-",
    kernel: str = "-",
    phase: str = "-",
) -> str:
    return "\t".join([full_name, str(creation), str(referenced), gen, system, kernel, phase])


class FakeRunner:
    def __init__(self, responses: dict[tuple[str, ...], tuple[int, str, str]] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        cmd = list(argv)
        self.calls.append(cmd)
        key = tuple(cmd)
        if key in self.responses:
            return self.responses[key]
        if cmd[:2] in (["zfs", "snapshot"], ["zfs", "destroy"], ["zfs", "rollback"], ["zfs", "clone"]):
            return 0, "", ""
        if cmd[:2] == ["zfs", "diff"]:
            return 0, "M\t/etc/hosts\n", ""
        return 1, "", f"unexpected command: {cmd}"


class ZfsRebuildSnapshotsTest(unittest.TestCase):
    def test_snapshot_naming_and_parsing(self) -> None:
        now = dt.datetime(2026, 12, 22, 1, 2, 3, tzinfo=dt.timezone.utc)
        name = zrs.format_snapshot_name("elysian-rebuild", 42, now=now)
        self.assertEqual(name, "elysian-rebuild-gen-42-20261222-010203")
        self.assertEqual(
            zrs.parse_snapshot_name(name),
            ("rebuild", 42, "20261222-010203"),
        )
        self.assertEqual(
            zrs.parse_snapshot_name("nixos-gen-17-20261201-120000"),
            ("legacy-nixos", 17, "20261201-120000"),
        )
        self.assertEqual(
            zrs.parse_snapshot_name("nixos-20261115-083000"),
            ("legacy-nixos", None, "20261115-083000"),
        )
        self.assertEqual(
            zrs.parse_snapshot_name("pre-rollback-20261222-010500"),
            ("pre-rollback", None, "20261222-010500"),
        )
        self.assertEqual(zrs.parse_snapshot_name("manual-backup"), ("other", None, None))

        with self.assertRaises(zrs.SnapshotError):
            zrs.format_snapshot_name("bad/prefix", 1, now=now)
        with self.assertRaises(zrs.SnapshotError):
            zrs.format_snapshot_name("elysian-rebuild", True, now=now)  # type: ignore[arg-type]
        with self.assertRaises(zrs.SnapshotError):
            zrs.validate_snapshot_ref("rpool/nixos/root")
        with self.assertRaises(zrs.SnapshotError):
            zrs.validate_dataset_name("rpool/../evil")

    def test_zfs_property_parsing(self) -> None:
        raw = "\n".join(
            [
                _tsv_row(
                    "rpool/nixos/root@elysian-rebuild-gen-5-20261220-120000",
                    1700000000,
                    987654,
                    "5",
                    "/nix/store/abc-nixos-system",
                    "6.18.1",
                    "switch",
                ),
                _tsv_row(
                    "rpool/nixos/root@nixos-20261101-000000",
                    1690000000,
                    123456,
                ),
            ]
        )
        recs = zrs.parse_zfs_list_output(raw)
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0].generation, 5)
        self.assertEqual(recs[0].system, "/nix/store/abc-nixos-system")
        self.assertEqual(recs[0].kernel, "6.18.1")
        self.assertEqual(recs[0].phase, "switch")
        self.assertEqual(recs[0].kind, "rebuild")
        self.assertEqual(recs[1].kind, "legacy-nixos")
        self.assertIsNone(recs[1].system)

    def test_sanoid_snapshot_names_are_accepted(self) -> None:
        name = "autosnap_2026-12-21_08:00:02_hourly"
        raw = _tsv_row(f"rpool/nixos@{name}", 1700000000, 4096)
        recs = zrs.parse_zfs_list_output(raw)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].snap_name, name)
        self.assertEqual(recs[0].kind, "other")
        _dataset, parsed = zrs.validate_snapshot_ref(f"rpool/nixos@{name}")
        self.assertEqual(parsed, name)

    def test_exclude_datasets_filtering(self) -> None:
        excludes = ["rpool/nixos/var/cache", "rpool/nixos/var/tmp/"]
        self.assertTrue(zrs.is_dataset_excluded("rpool/nixos/var/cache", excludes))
        self.assertTrue(zrs.is_dataset_excluded("rpool/nixos/var/cache/nix", excludes))
        self.assertTrue(zrs.is_dataset_excluded("rpool/nixos/var/tmp", excludes))
        self.assertFalse(zrs.is_dataset_excluded("rpool/nixos/var/cache2", excludes))
        self.assertFalse(zrs.is_dataset_excluded("rpool/nixos/var/log", excludes))

    def test_retention_never_prunes_below_min_keep(self) -> None:
        day = 86400
        now_epoch = 100 * day
        rows = []
        # 7 rebuild snapshots all OLDER than 14 days (days 50..56 ago).
        for i in range(7):
            gen = 10 + i
            ts = now_epoch - (60 - i) * day
            rows.append(
                _tsv_row(
                    f"rpool/nixos/root@elysian-rebuild-gen-{gen}-20261001-00000{i}",
                    ts,
                    gen=str(gen),
                )
            )
        # Pre-rollback and legacy snapshots must never be pruned by rebuild retention.
        rows.append(_tsv_row("rpool/nixos/root@pre-rollback-20260101-000000", 1 * day))
        rows.append(_tsv_row("rpool/nixos/root@nixos-20260101-000000", 1 * day))

        recs = zrs.parse_zfs_list_output("\n".join(rows))
        plan = zrs.plan_retention(recs, retention_days=14, min_keep=5, now_epoch=now_epoch)
        pruned_names = sorted(r.snap_name for r in plan["prune"])
        self.assertEqual(
            pruned_names,
            [
                "elysian-rebuild-gen-10-20261001-000000",
                "elysian-rebuild-gen-11-20261001-000001",
            ],
        )
        kept_rebuild = [r for r in plan["keep"] if r.kind == "rebuild"]
        self.assertEqual(len(kept_rebuild), 5)
        self.assertEqual(
            len([r for r in plan["keep"] if r.kind in ("pre-rollback", "legacy-nixos")]),
            2,
        )

    def test_create_snapshots_skips_excluded_and_tags_properties(self) -> None:
        runner = FakeRunner(
            {
                ("zfs", "list", "-H", "-r", "-o", "name", "rpool/nixos/var"): (
                    0,
                    "rpool/nixos/var\nrpool/nixos/var/log\nrpool/nixos/var/cache\nrpool/nixos/var/cache/foo\n",
                    "",
                )
            }
        )
        now = dt.datetime(2026, 12, 22, 2, 0, 0, tzinfo=dt.timezone.utc)
        res = zrs.create_snapshots(
            runner,
            datasets=["rpool/nixos/var"],
            exclude_datasets=["rpool/nixos/var/cache"],
            prefix="elysian-rebuild",
            gen=9,
            system_path="/nix/store/sys9",
            kernel="6.18.2",
            phase="pre-rebuild",
            apply=True,
            now=now,
        )
        self.assertEqual(res["datasets"], ["rpool/nixos/var", "rpool/nixos/var/log"])
        self.assertEqual(len(res["created"]), 2)
        snap_cmds = [c for c in runner.calls if c[:2] == ["zfs", "snapshot"]]
        self.assertEqual(len(snap_cmds), 2)
        self.assertIn("org.elysian:phase=pre-rebuild", snap_cmds[0])
        self.assertIn("org.elysian:gen=9", snap_cmds[0])

    def test_rollback_dry_run_safety_snapshot_and_newer_guard(self) -> None:
        target_snap = "rpool/nixos/root@elysian-rebuild-gen-10-20261220-120000"
        newer_snap = "rpool/nixos/root@elysian-rebuild-gen-11-20261221-120000"
        list_cmd = (
            "zfs",
            "list",
            "-H",
            "-p",
            "-t",
            "snapshot",
            "-o",
            "name,creation,referenced,org.elysian:gen,org.elysian:system,org.elysian:kernel,org.elysian:phase",
            "-r",
            "rpool/nixos/root",
        )
        stdout = "\n".join(
            [
                _tsv_row(target_snap, 1000, gen="10"),
                _tsv_row(newer_snap, 2000, gen="11"),
            ]
        )
        runner = FakeRunner({list_cmd: (0, stdout, "")})

        # Refuse when newer snapshot exists without --recursive or --force-newer.
        with self.assertRaisesRegex(zrs.SnapshotError, "newer snapshots exist"):
            zrs.run_rollback(runner, snapshot_ref=target_snap, apply=True)
        self.assertEqual([c for c in runner.calls if c[1] == "rollback"], [])

        # Dry-run with --recursive performs zero mutating commands.
        now = dt.datetime(2026, 12, 22, 3, 4, 5, tzinfo=dt.timezone.utc)
        dry = zrs.run_rollback(
            runner,
            snapshot_ref=target_snap,
            apply=False,
            recursive=True,
            now=now,
        )
        self.assertFalse(dry["applied"])
        self.assertEqual(dry["safety_snapshot"], "rpool/nixos/root@pre-rollback-20261222-030405")
        self.assertEqual([c for c in runner.calls if c[1] in ("snapshot", "rollback")], [])

        # --apply takes safety snapshot FIRST, then rolls back with -r.
        applied = zrs.run_rollback(
            runner,
            snapshot_ref=target_snap,
            apply=True,
            force_newer=True,
            now=now,
        )
        self.assertTrue(applied["applied"])
        muts = [c for c in runner.calls if c[1] in ("snapshot", "rollback")]
        self.assertEqual(muts[0][1], "snapshot")
        self.assertEqual(muts[0][-1], "rpool/nixos/root@pre-rollback-20261222-030405")
        self.assertEqual(muts[1], ["zfs", "rollback", "-r", target_snap])

    def test_clone_boot_and_cli_dry_run(self) -> None:
        snap = "rpool/nixos/root@elysian-rebuild-gen-10-20261220-120000"
        runner = FakeRunner()
        now = dt.datetime(2026, 12, 22, 4, 0, 0, tzinfo=dt.timezone.utc)

        # Colliding target rejected.
        with self.assertRaises(zrs.SnapshotError):
            zrs.run_clone_boot(
                runner,
                snapshot_ref=snap,
                target_dataset="rpool/nixos/root",
                apply=True,
                now=now,
            )

        # Dry-run CLI emits JSON and performs zero mutations.
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = zrs.main(
                ["clone-boot", snap, "--target", "rpool/nixos/root-be10", "--json"],
                runner=runner,
            )
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["applied"])
        self.assertEqual(runner.calls, [])

        # Apply takes safety snapshot BEFORE zfs clone.
        zrs.run_clone_boot(
            runner,
            snapshot_ref=snap,
            target_dataset="rpool/nixos/root-be10",
            apply=True,
            now=now,
        )
        self.assertEqual(runner.calls[0][1], "snapshot")
        self.assertEqual(runner.calls[1], ["zfs", "clone", snap, "rpool/nixos/root-be10"])

    def test_rollback_no_newer_uses_r_for_openzfs_safety_snapshot_and_prints_note(self) -> None:
        target_snap = "rpool/nixos/root@elysian-rebuild-gen-10-20261220-120000"
        list_cmd = (
            "zfs",
            "list",
            "-H",
            "-p",
            "-t",
            "snapshot",
            "-o",
            "name,creation,referenced,org.elysian:gen,org.elysian:system,org.elysian:kernel,org.elysian:phase",
            "-r",
            "rpool/nixos/root",
        )
        created_after_target: set[str] = set()

        def openzfs_runner(argv):
            cmd = list(argv)
            if tuple(cmd) == list_cmd:
                return 0, _tsv_row(target_snap, 1000, gen="10") + "\n", ""
            if cmd[:2] == ["zfs", "snapshot"]:
                created_after_target.add(cmd[-1])
                return 0, "", ""
            if cmd[:2] == ["zfs", "rollback"]:
                if created_after_target and "-r" not in cmd:
                    return (
                        1,
                        "",
                        f"cannot rollback to '{target_snap}': more recent snapshots or bookmarks exist",
                    )
                return 0, "", ""
            return 1, "", f"unexpected: {cmd}"

        out = io.StringIO()
        with redirect_stdout(out):
            rc = zrs.main(["rollback", target_snap, "--apply"], runner=openzfs_runner)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("zfs rollback -r", text)
        self.assertIn("WARNING: On OpenZFS", text)
        self.assertIn("clone-boot", text)
        self.assertEqual(len(created_after_target), 1)

    def test_create_snapshots_prune_never_prunes_excluded_descendants(self) -> None:
        day = 86400
        now = dt.datetime(2026, 12, 22, 0, 0, 0, tzinfo=dt.timezone.utc)
        now_epoch = int(now.timestamp())
        old_ts = now_epoch - 40 * day
        list_snaps_cmd = (
            "zfs",
            "list",
            "-H",
            "-p",
            "-t",
            "snapshot",
            "-o",
            "name,creation,referenced,org.elysian:gen,org.elysian:system,org.elysian:kernel,org.elysian:phase",
            "-d",
            "1",
            "rpool/nixos/var",
            "rpool/nixos/var/log",
        )
        # Even if a fake runner returns excluded descendant rows, create_snapshots must filter them out.
        stdout = "\n".join(
            [
                _tsv_row("rpool/nixos/var/cache@elysian-rebuild-gen-1-20261101-000000", old_ts, gen="1"),
                _tsv_row("rpool/nixos/var/cache/sub@elysian-rebuild-gen-1-20261101-000000", old_ts, gen="1"),
                _tsv_row("rpool/nixos/var/log@elysian-rebuild-gen-1-20261101-000000", old_ts, gen="1"),
            ]
        )
        runner = FakeRunner(
            {
                ("zfs", "list", "-H", "-r", "-o", "name", "rpool/nixos/var"): (
                    0,
                    "rpool/nixos/var\nrpool/nixos/var/log\nrpool/nixos/var/cache\nrpool/nixos/var/cache/sub\n",
                    "",
                ),
                list_snaps_cmd: (0, stdout, ""),
            }
        )
        res = zrs.create_snapshots(
            runner,
            datasets=["rpool/nixos/var"],
            exclude_datasets=["rpool/nixos/var/cache"],
            prefix="elysian-rebuild",
            gen=2,
            system_path="/nix/store/sys2",
            kernel="6.18.2",
            phase="switch",
            apply=True,
            prune=True,
            retention_days=14,
            min_keep=0,
            now=now,
        )
        self.assertEqual(
            res["pruned"],
            ["rpool/nixos/var/log@elysian-rebuild-gen-1-20261101-000000"],
        )
        destroy_cmds = [c for c in runner.calls if c[:2] == ["zfs", "destroy"]]
        self.assertEqual(
            destroy_cmds,
            [["zfs", "destroy", "rpool/nixos/var/log@elysian-rebuild-gen-1-20261101-000000"]],
        )

    def test_cli_list_and_diff(self) -> None:
        list_cmd = (
            "zfs",
            "list",
            "-H",
            "-p",
            "-t",
            "snapshot",
            "-o",
            "name,creation,referenced,org.elysian:gen,org.elysian:system,org.elysian:kernel,org.elysian:phase",
        )
        stdout = "\n".join(
            [
                _tsv_row("rpool/nixos/root@elysian-rebuild-gen-1-20261220-000000", 100, 4096, "1"),
                _tsv_row("rpool/nixos/root@nixos-20261120-000000", 50, 2048),
                _tsv_row("rpool/nixos/root@manual-tag", 75, 1024),
            ]
        )
        runner = FakeRunner({list_cmd: (0, stdout, "")})
        out = io.StringIO()
        with redirect_stdout(out):
            rc = zrs.main(["list", "--json"], runner=runner)
        self.assertEqual(rc, 0)
        items = json.loads(out.getvalue())
        self.assertEqual(len(items), 2)

        diff_out = io.StringIO()
        with redirect_stdout(diff_out):
            rc = zrs.main(
                ["diff", "rpool/nixos/root@elysian-rebuild-gen-1-20261220-000000"],
                runner=runner,
            )
        self.assertEqual(rc, 0)
        self.assertIn("/etc/hosts", diff_out.getvalue())


if __name__ == "__main__":
    unittest.main()
