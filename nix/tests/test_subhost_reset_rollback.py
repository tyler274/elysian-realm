#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression tests for elysian-subhost-reset rollback and busy fallback (DAB-1920)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "elysian-subhost-vm.nix"
SCRATCH_ROOT = Path("/agents/elysian/host/tmp")


def _render_reset_script(
    *,
    active_mnt: str,
    src_img: str,
    ovmf_vars: str,
    require_agents_pool: bool = True,
    with_base_image: bool = True,
    with_logd: bool = True,
    user: str = "",
    group: str = "",
) -> str:
    """Extract and instantiate the bash body of resetHelper for mock testing."""
    uid_name = user or "elysian-subhost"
    gid_name = group or "elysian-subhost"
    if require_agents_pool:
        agents_probe = f"""
probe='{active_mnt}'
while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
  probe="$(dirname "$probe")"
done
src="$(findmnt -n -o SOURCE --target "$probe" || true)"
case "$src" in
  agents/*) ;;
  *)
    echo "elysian-subhost-reset: refusing unmounted agents path (probe='$probe', source='$src')" >&2
    exit 1
    ;;
esac
"""
        mnt_case = "/agents/?*"
    else:
        agents_probe = ""
        mnt_case = "/?*"

    stop_logd = "systemctl stop elysian-subhost-logd.service || true" if with_logd else ""
    start_logd = "systemctl start elysian-subhost-logd.service" if with_logd else ""

    if with_base_image:
        inplace_body = f"""
active_mnt="$(zfs get -H -o value mountpoint "$active_ds")"
case "$active_mnt" in
  {mnt_case}) ;;
  *)
    echo "elysian-subhost-reset: refusing unexpected active mountpoint '$active_mnt'" >&2
    exit 1
    ;;
esac
case "$active_mnt" in
  *"/../"*|*"/.."|*"/./"*|*"/."|*"//"*)
    echo "elysian-subhost-reset: refusing traversal in active mountpoint '$active_mnt'" >&2
    exit 1
    ;;
esac
if [ -L "$active_mnt" ]; then
  echo "elysian-subhost-reset: refusing symlink active mountpoint '$active_mnt'" >&2
  exit 1
fi
mounted_src="$(findmnt -n -o SOURCE --mountpoint "$active_mnt" 2>/dev/null || true)"
if [ "$mounted_src" != "$active_ds" ]; then
  zfs mount "$active_ds" || true
  mounted_src="$(findmnt -n -o SOURCE --mountpoint "$active_mnt" 2>/dev/null || true)"
fi
if [ "$mounted_src" != "$active_ds" ]; then
  echo "elysian-subhost-reset: refusing unverified mountpoint '$active_mnt' (source='$mounted_src', expected='$active_ds')" >&2
  exit 1
fi
if [ ! -d "$active_mnt" ]; then
  echo "elysian-subhost-reset: active mountpoint '$active_mnt' is not a directory" >&2
  exit 1
fi
resolved_mnt="$(realpath -e -- "$active_mnt")"
if [ "$resolved_mnt" != "$active_mnt" ]; then
  echo "elysian-subhost-reset: refusing non-canonical or symlink-parent mountpoint '$active_mnt' (resolved='$resolved_mnt')" >&2
  exit 1
fi

src_img='{src_img}'
if [ ! -f "$src_img" ]; then
  echo "elysian-subhost-reset: baseImagePackage missing '$src_img'" >&2
  exit 1
fi
dst_img="$active_mnt/l1-root.raw"
dst_vars="$active_mnt/OVMF_VARS.fd"
dst_tpm="$active_mnt/tpm"
if [ -L "$dst_img" ] || [ -L "$dst_vars" ] || [ -L "$dst_tpm" ]; then
  echo "elysian-subhost-reset: refusing symlink target under '$active_mnt'" >&2
  exit 1
fi
if {{ [ -e "$dst_img" ] && [ ! -f "$dst_img" ]; }} || {{ [ -e "$dst_vars" ] && [ ! -f "$dst_vars" ]; }}; then
  echo "elysian-subhost-reset: refusing non-regular file target under '$active_mnt'" >&2
  exit 1
fi

tmp_img=""
tmp_vars=""
cleanup_tmp() {{
  if [ -n "$tmp_img" ]; then
    rm -f "$tmp_img"
  fi
  if [ -n "$tmp_vars" ]; then
    rm -f "$tmp_vars"
  fi
}}
trap cleanup_tmp EXIT

tmp_img="$(mktemp "$active_mnt/.l1-root.raw.tmp.XXXXXX")"
src_sha="$(sha256sum "$src_img" | awk '{{print $1}}')"
cp --reflink=auto "$src_img" "$tmp_img"
dst_sha="$(sha256sum "$tmp_img" | awk '{{print $1}}')"
if [ "$src_sha" != "$dst_sha" ]; then
  echo "elysian-subhost-reset: sha256 mismatch refreshing base image" >&2
  exit 1
fi
chown '{uid_name}:{gid_name}' "$tmp_img"
chmod 0640 "$tmp_img"
mv -fT "$tmp_img" "$dst_img"
tmp_img=""

tmp_vars="$(mktemp "$active_mnt/.OVMF_VARS.fd.tmp.XXXXXX")"
install -m 0640 -o '{uid_name}' -g '{gid_name}' '{ovmf_vars}' "$tmp_vars"
mv -fT "$tmp_vars" "$dst_vars"
tmp_vars=""
trap - EXIT

if [ -e "$dst_tpm" ] && [ ! -d "$dst_tpm" ]; then
  echo "elysian-subhost-reset: refusing non-directory TPM path '$dst_tpm'" >&2
  exit 1
fi
if [ -d "$dst_tpm" ]; then
  rm -rf -- "$dst_tpm"
fi
install -d -m 0750 -o '{uid_name}' -g '{gid_name}' "$dst_tpm"

if zfs list -H -t snapshot "$local_snap" >/dev/null 2>&1; then
  zfs destroy "$local_snap"
fi
zfs snapshot -o org.elysian:image-path=/nix/store/mock-base "$local_snap"
"""
    else:
        inplace_body = (
            'echo "elysian-subhost-reset: cannot refresh \'$active_ds\' in place '
            'without baseImagePackage" >&2\nexit 1\n'
        )

    return f"""#!/usr/bin/env bash
set -euo pipefail
refresh_base=0
if [ "$#" -gt 0 ]; then
  if [ "$#" -eq 1 ] && [ "$1" = "--refresh-base" ]; then
    refresh_base=1
  else
    echo "usage: elysian-subhost-reset [--refresh-base]" >&2
    exit 2
  fi
fi
{agents_probe}
active_ds='agents/elysian/vms/subhost-l1'
base_snap='agents/elysian/vms/base@golden'
local_snap='agents/elysian/vms/subhost-l1@golden'

systemctl stop elysian-subhost-vm.service || true
systemctl stop elysian-subhost-swtpm.service || true
{stop_logd}
systemctl stop elysian-subhost-prepare.service || true

need_inplace_refresh=0
if [ "$refresh_base" -eq 0 ]; then
  if zfs list -H "$active_ds" >/dev/null 2>&1; then
    if zfs list -H -t snapshot "$local_snap" >/dev/null 2>&1; then
      zfs rollback -r "$local_snap"
    else
      destroy_err=""
      if ! destroy_err="$(zfs destroy -r "$active_ds" 2>&1)"; then
        printf '%s\\n' "$destroy_err" >&2
        if printf '%s\\n' "$destroy_err" | grep -qi 'dataset is busy'; then
          echo "elysian-subhost-reset: legacy clone lacks '$local_snap'; retry with --refresh-base" >&2
        fi
        exit 1
      fi
    fi
  fi
else
  if zfs list -H "$active_ds" >/dev/null 2>&1; then
    destroy_err=""
    if ! destroy_err="$(zfs destroy -r "$active_ds" 2>&1)"; then
      if printf '%s\\n' "$destroy_err" | grep -qi 'dataset is busy'; then
        echo "elysian-subhost-reset: '$active_ds' is busy (mount namespace); falling back to in-place refresh" >&2
        need_inplace_refresh=1
      else
        printf '%s\\n' "$destroy_err" >&2
        exit 1
      fi
    fi
  fi
  if [ "$need_inplace_refresh" -eq 0 ]; then
    if zfs list -H -t snapshot "$base_snap" >/dev/null 2>&1; then
      zfs destroy "$base_snap"
    fi
  else
{inplace_body}
  fi
fi

systemctl start elysian-subhost-prepare.service
{start_logd}
systemctl start elysian-subhost-vm.service
"""


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class SubhostResetRollbackTests(unittest.TestCase):
    def test_module_contains_all_rollback_and_safety_contracts(self) -> None:
        text = MODULE_PATH.read_text(encoding="utf-8")
        self.assertIn("pkgs.gawk", text)
        self.assertIn("pkgs.gnugrep", text)
        self.assertIn("systemctl stop elysian-subhost-logd.service || true", text)
        self.assertIn("systemctl start elysian-subhost-logd.service", text)
        self.assertIn('zfs rollback -r "$local_snap"', text)
        self.assertEqual(text.count('zfs destroy -r "$active_ds"'), 2)
        self.assertNotIn('zfs destroy "$active_ds"', text)
        self.assertNotIn("zfs destroy -R", text)
        self.assertIn('zfs snapshot "$local_snap"', text)
        self.assertIn("dataset is busy", text)
        self.assertIn("sha256sum", text)
        self.assertIn("chmod 0640", text)
        self.assertIn("refusing symlink target under", text)
        self.assertIn("refusing non-regular file target under", text)
        self.assertIn("refusing non-canonical or symlink-parent mountpoint", text)
        self.assertIn("mv -fT", text)
        self.assertIn("/agents/?*", text)
        self.assertIn('*"/."', text)
        self.assertIn('realpath -e -- "$active_mnt"', text)
        self.assertIn("refusing unexpected active mountpoint", text)
        self.assertIn("refusing traversal in active mountpoint", text)
        self.assertIn("cannot refresh", text)

        # Verify ordering: logd is stopped before ZFS ops and restarted before vm.
        stop_logd_idx = text.index("systemctl stop elysian-subhost-logd.service || true")
        stop_prepare_idx = text.index("systemctl stop elysian-subhost-prepare.service || true")
        rollback_idx = text.index('zfs rollback -r "$local_snap"')
        start_prepare_idx = text.index("systemctl start elysian-subhost-prepare.service")
        start_logd_idx = text.index("systemctl start elysian-subhost-logd.service")
        start_vm_idx = text.index("systemctl start elysian-subhost-vm.service")
        self.assertLess(stop_logd_idx, stop_prepare_idx)
        self.assertLess(stop_prepare_idx, rollback_idx)
        self.assertLess(rollback_idx, start_prepare_idx)
        self.assertLess(start_prepare_idx, start_logd_idx)
        self.assertLess(start_logd_idx, start_vm_idx)

    def _run_mocked(
        self,
        args: list[str],
        *,
        has_local_snap: bool,
        destroy_active_busy: bool,
        active_mnt_override: str | None = None,
        mounted_src: str = "agents/elysian/vms/subhost-l1",
        setup_symlink: str | None = None,
        with_base_image: bool = True,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], Path, Path]:
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        td = Path(tempfile.mkdtemp(prefix="dab1920-reset-", dir=str(SCRATCH_ROOT)))
        self.addCleanup(lambda: shutil.rmtree(td, ignore_errors=True))
        bin_dir = td / "bin"
        bin_dir.mkdir()
        log_file = td / "calls.log"
        mnt_dir = td / "mnt"
        mnt_dir.mkdir()
        (mnt_dir / "l1-root.raw").write_bytes(b"old-disk-bytes")
        (mnt_dir / "OVMF_VARS.fd").write_bytes(b"old-vars")
        tpm_dir = mnt_dir / "tpm"
        tpm_dir.mkdir()
        (tpm_dir / "tpm2-00.permall").write_bytes(b"stale-tpm")

        src_dir = td / "src"
        src_dir.mkdir()
        src_img = src_dir / "l1-root.raw"
        src_img.write_bytes(b"new-golden-disk-bytes")
        ovmf_vars = src_dir / "OVMF_VARS.fd"
        ovmf_vars.write_bytes(b"clean-ovmf-vars")

        if setup_symlink == "disk":
            (mnt_dir / "l1-root.raw").unlink()
            (mnt_dir / "l1-root.raw").symlink_to(src_dir / "victim")
        elif setup_symlink == "disk-dir":
            (mnt_dir / "l1-root.raw").unlink()
            (mnt_dir / "l1-root.raw").mkdir()
        elif setup_symlink == "parent-link":
            real_parent = td / "real-parent"
            real_sub = real_parent / "sub"
            shutil.copytree(mnt_dir, real_sub)
            link_parent = td / "mnt-link"
            link_parent.symlink_to(real_parent)
            mnt_dir = link_parent / "sub"

        reported_mnt = active_mnt_override if active_mnt_override is not None else str(mnt_dir)
        script = td / "elysian-subhost-reset"
        _write_exec(
            script,
            _render_reset_script(
                active_mnt=reported_mnt,
                src_img=str(src_img),
                ovmf_vars=str(ovmf_vars),
                require_agents_pool=True,
                with_base_image=with_base_image,
                user=os.environ.get("USER", "root"),
                group="users",
            ),
        )

        # Stub systemctl, findmnt, zfs, chown, install (strip -o/-g for unprivileged test).
        _write_exec(
            bin_dir / "systemctl",
            f'#!/usr/bin/env bash\necho "systemctl $*" >> "{log_file}"\n',
        )
        _write_exec(
            bin_dir / "findmnt",
            f'#!/usr/bin/env bash\necho "findmnt $*" >> "{log_file}"\necho "{mounted_src}"\n',
        )
        local_flag = "0" if has_local_snap else "1"
        busy_flag = "1" if destroy_active_busy else "0"
        _write_exec(
            bin_dir / "zfs",
            f"""#!/usr/bin/env bash
echo "zfs $*" >> "{log_file}"
case "$1" in
  list)
    if [ "${{3:-}}" = "-t" ] && [ "${{4:-}}" = "snapshot" ]; then
      if [ "${{5:-}}" = "agents/elysian/vms/subhost-l1@golden" ]; then
        exit {local_flag}
      fi
      exit 0
    fi
    exit 0
    ;;
  destroy)
    if [ "${{2:-}}" = "-r" ] && [ "${{3:-}}" = "agents/elysian/vms/subhost-l1" ] && [ "{busy_flag}" = "1" ]; then
      echo "cannot destroy 'agents/elysian/vms/subhost-l1': dataset is busy" >&2
      exit 1
    fi
    exit 0
    ;;
  get)
    echo "{reported_mnt}"
    exit 0
    ;;
  rollback|snapshot|mount)
    exit 0
    ;;
esac
exit 1
""",
        )
        _write_exec(
            bin_dir / "chown",
            f'#!/usr/bin/env bash\necho "chown $*" >> "{log_file}"\n',
        )
        real_install = shutil.which("install") or "/usr/bin/install"
        _write_exec(
            bin_dir / "install",
            f"""#!/usr/bin/env bash
echo "install $*" >> "{log_file}"
out=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o|-g) shift 2 ;;
    *) out+=("$1"); shift ;;
  esac
done
exec "{real_install}" "${{out[@]}}"
""",
        )

        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        res = subprocess.run([str(script), *args], env=env, capture_output=True, text=True)
        calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
        return res, calls, mnt_dir, src_dir

    def test_normal_reset_uses_in_place_rollback(self) -> None:
        res, calls, mnt_dir, _ = self._run_mocked(
            [], has_local_snap=True, destroy_active_busy=True
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("systemctl stop elysian-subhost-logd.service", calls)
        self.assertIn("zfs rollback -r agents/elysian/vms/subhost-l1@golden", calls)
        self.assertFalse(any(c.startswith("zfs destroy ") for c in calls))
        self.assertLess(
            calls.index("systemctl start elysian-subhost-prepare.service"),
            calls.index("systemctl start elysian-subhost-logd.service"),
        )
        self.assertLess(
            calls.index("systemctl start elysian-subhost-logd.service"),
            calls.index("systemctl start elysian-subhost-vm.service"),
        )
        self.assertEqual((mnt_dir / "l1-root.raw").read_bytes(), b"old-disk-bytes")

    def test_normal_reset_legacy_clone_falls_back_to_destroy(self) -> None:
        res, calls, _, _ = self._run_mocked([], has_local_snap=False, destroy_active_busy=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("zfs destroy -r agents/elysian/vms/subhost-l1", calls)
        self.assertFalse(any(c.startswith("zfs destroy -R ") for c in calls))
        self.assertNotIn("zfs rollback -r agents/elysian/vms/subhost-l1@golden", calls)

    def test_refresh_base_prefers_clone_recreate_when_not_busy(self) -> None:
        res, calls, mnt_dir, _ = self._run_mocked(
            ["--refresh-base"], has_local_snap=True, destroy_active_busy=False
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("zfs destroy -r agents/elysian/vms/subhost-l1", calls)
        self.assertFalse(any(c.startswith("zfs destroy -R ") for c in calls))
        self.assertIn("zfs destroy agents/elysian/vms/base@golden", calls)
        self.assertEqual((mnt_dir / "l1-root.raw").read_bytes(), b"old-disk-bytes")

    def test_refresh_base_busy_falls_back_to_atomic_inplace_refresh(self) -> None:
        res, calls, mnt_dir, _ = self._run_mocked(
            ["--refresh-base"], has_local_snap=True, destroy_active_busy=True
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("falling back to in-place refresh", res.stderr)
        self.assertIn("zfs destroy -r agents/elysian/vms/subhost-l1", calls)
        self.assertFalse(any(c.startswith("zfs destroy -R ") for c in calls))
        self.assertEqual((mnt_dir / "l1-root.raw").read_bytes(), b"new-golden-disk-bytes")
        mode = stat.S_IMODE((mnt_dir / "l1-root.raw").stat().st_mode)
        self.assertEqual(mode, 0o640)
        self.assertEqual((mnt_dir / "OVMF_VARS.fd").read_bytes(), b"clean-ovmf-vars")
        self.assertTrue((mnt_dir / "tpm").is_dir())
        self.assertEqual(list((mnt_dir / "tpm").iterdir()), [])
        self.assertIn("zfs destroy agents/elysian/vms/subhost-l1@golden", calls)
        self.assertNotIn("zfs destroy agents/elysian/vms/base@golden", calls)
        self.assertTrue(
            any(
                c.startswith("zfs snapshot ") and c.endswith("agents/elysian/vms/subhost-l1@golden")
                for c in calls
            )
        )

    def test_refresh_base_busy_refuses_symlink_disk(self) -> None:
        res, calls, _, src_dir = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            setup_symlink="disk",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("refusing symlink target", res.stderr)
        self.assertFalse((src_dir / "victim").exists())
        self.assertFalse(any(c.startswith("zfs snapshot ") for c in calls))

    def test_refresh_base_busy_refuses_non_agents_mountpoint(self) -> None:
        res, calls, mnt_dir, _ = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            active_mnt_override="/etc/nixos",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("refusing unexpected active mountpoint", res.stderr)
        self.assertEqual((mnt_dir / "l1-root.raw").read_bytes(), b"old-disk-bytes")
        self.assertFalse(any(c.startswith("zfs snapshot ") for c in calls))

    def test_refresh_base_busy_refuses_without_base_image(self) -> None:
        res, _, mnt_dir, _ = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            with_base_image=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("without baseImagePackage", res.stderr)
        self.assertEqual((mnt_dir / "l1-root.raw").read_bytes(), b"old-disk-bytes")

    def test_refresh_base_busy_refuses_directory_target_and_trailing_dot_and_parent_symlink(
        self,
    ) -> None:
        res_dir, calls_dir, _, _ = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            setup_symlink="disk-dir",
        )
        self.assertNotEqual(res_dir.returncode, 0)
        self.assertIn("refusing non-regular file target", res_dir.stderr)
        self.assertFalse(any(c.startswith("zfs snapshot ") for c in calls_dir))

        res_dot, calls_dot, _, _ = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            active_mnt_override="/agents/elysian/.",
        )
        self.assertNotEqual(res_dot.returncode, 0)
        self.assertIn("refusing traversal in active mountpoint", res_dot.stderr)
        self.assertFalse(any(c.startswith("zfs snapshot ") for c in calls_dot))

        res_par, calls_par, _, _ = self._run_mocked(
            ["--refresh-base"],
            has_local_snap=True,
            destroy_active_busy=True,
            setup_symlink="parent-link",
        )
        self.assertNotEqual(res_par.returncode, 0)
        self.assertIn("refusing non-canonical or symlink-parent mountpoint", res_par.stderr)
        self.assertFalse(any(c.startswith("zfs snapshot ") for c in calls_par))


if __name__ == "__main__":
    unittest.main()
