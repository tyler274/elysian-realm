#!/usr/bin/env python3
"""Offline unit tests for scripts/provision-subhost-l1-base.sh (DAB-1531)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "provision-subhost-l1-base.sh"
SCRATCH_PARENT = (
    Path("/agents/elysian/host/tmp")
    if Path("/agents/elysian/host/tmp").is_dir()
    else None
)


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class ProvisionSubhostL1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(
            prefix="test-prov-l1-", dir=SCRATCH_PARENT
        )
        self.base = Path(self._td.name)
        self.src_img = self.base / "l1-root.raw"
        self.src_img.write_bytes(b"synthetic-l1-gpt-image-bytes")
        self.mount_dir = self.base / "mount"
        self.mount_dir.mkdir()
        self.findmnt_ok = _make_exec(
            self.base / "findmnt-ok",
            "#!/usr/bin/env bash\necho 'agents/elysian/vms/base'\n",
        )
        self.findmnt_rpool = _make_exec(
            self.base / "findmnt-rpool",
            "#!/usr/bin/env bash\necho 'rpool/nixos/vms/base'\n",
        )
        self.findmnt_fail = _make_exec(
            self.base / "findmnt-fail",
            "#!/usr/bin/env bash\nexit 1\n",
        )
        self.zfs_log = self.base / "zfs.log"
        self.zfs_mock = _make_exec(
            self.base / "zfs-mock",
            f"#!/usr/bin/env bash\n"
            f'if [[ "$1" == "list" ]]; then exit 1; fi\n'
            f'echo "$*" >> "{self.zfs_log}"\n'
            f"exit 0\n",
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dry_run_valid(self) -> None:
        res = self._run(
            "--source-image",
            str(self.src_img),
            "--findmnt-bin",
            str(self.findmnt_ok),
            "--zfs-bin",
            str(self.zfs_mock),
            "--dry-run",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DRY_RUN_OK", res.stdout)
        self.assertIn(
            "GOLDEN_REF=agents/elysian/vms/base@golden/l1-root.raw",
            res.stdout,
        )
        self.assertFalse(self.zfs_log.exists())

    def test_rejects_rpool_dataset(self) -> None:
        res = self._run(
            "--source-image",
            str(self.src_img),
            "--dataset",
            "rpool/vms/base",
            "--findmnt-bin",
            str(self.findmnt_ok),
            "--dry-run",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("rpool", res.stderr)

    def test_rejects_rpool_mount_source(self) -> None:
        res = self._run(
            "--source-image",
            str(self.src_img),
            "--findmnt-bin",
            str(self.findmnt_rpool),
            "--dry-run",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("rpool mount source", res.stderr)

    def test_rejects_unmounted_vms_dataset(self) -> None:
        res = self._run(
            "--source-image",
            str(self.src_img),
            "--findmnt-bin",
            str(self.findmnt_fail),
            "--dry-run",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not mounted", res.stderr)

    def test_rejects_traversal_and_tmp_paths(self) -> None:
        bad_datasets = [
            "agents/elysian/vms/../escape",
            "agents/elysian/vms/./base",
            "agents/elysian/vms/base/",
            "agents/elysian/vms//base",
            "agents/elysian/vms/base@snap",
        ]
        for ds in bad_datasets:
            res = self._run(
                "--source-image",
                str(self.src_img),
                "--dataset",
                ds,
                "--findmnt-bin",
                str(self.findmnt_ok),
                "--dry-run",
            )
            self.assertNotEqual(res.returncode, 0, f"expected fail for {ds}")

        bad_mounts = [
            "/tmp/vms/base",
            "/var/tmp/vms/base",
            "/agents/elysian/vms/../escape",
            "/agents/elysian/vms/.zfs/snapshot",
        ]
        for mp in bad_mounts:
            res = self._run(
                "--source-image",
                str(self.src_img),
                "--mount-path",
                mp,
                "--findmnt-bin",
                str(self.findmnt_ok),
                "--dry-run",
            )
            self.assertNotEqual(res.returncode, 0, f"expected fail for {mp}")

        tmp_src = self._run(
            "--source-image",
            "/tmp/fake-l1-root.raw",
            "--findmnt-bin",
            str(self.findmnt_ok),
            "--dry-run",
        )
        self.assertNotEqual(tmp_src.returncode, 0)
        self.assertIn("/tmp", tmp_src.stderr)

    def test_rejects_bad_snapshot_name(self) -> None:
        for snap in ["bad snap", "../snap", "snap;id", ""]:
            res = self._run(
                "--source-image",
                str(self.src_img),
                "--snapshot",
                snap,
                "--findmnt-bin",
                str(self.findmnt_ok),
                "--dry-run",
            )
            self.assertNotEqual(res.returncode, 0, f"expected fail for {snap!r}")

    def test_refuses_overwrite_of_existing_snapshot(self) -> None:
        zfs_exists = _make_exec(
            self.base / "zfs-exists",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        res = self._run(
            "--source-image",
            str(self.src_img),
            "--findmnt-bin",
            str(self.findmnt_ok),
            "--zfs-bin",
            str(zfs_exists),
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("already exists", res.stderr)

    def test_rejects_symlink_source_resolving_to_tmp(self) -> None:
        with tempfile.NamedTemporaryFile(dir="/tmp", prefix="bad-l1-") as tf:
            link = self.base / "link-to-tmp.raw"
            link.symlink_to(tf.name)
            res = self._run(
                "--source-image",
                str(link),
                "--findmnt-bin",
                str(self.findmnt_ok),
                "--dry-run",
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("/tmp resolved", res.stderr)


if __name__ == "__main__":
    unittest.main()
