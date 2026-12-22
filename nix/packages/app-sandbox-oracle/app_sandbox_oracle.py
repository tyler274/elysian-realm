#!/usr/bin/env python3
"""App sandboxing oracle: Nix eval assertions + live unprivileged bwrap smoke.

Pure Python 3 standard library. Never modifies host files or touches real
~/.ssh or /etc/shadow contents.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run_bwrap_smoke(bwrap_bin: str = "bwrap") -> dict[str, object]:
    """Run an unprivileged bubblewrap confinement smoke test with a canary ~/.ssh."""
    resolved = shutil.which(bwrap_bin)
    if resolved is None:
        return {
            "check": "live_bwrap_smoke",
            "status": "skipped",
            "detail": f"{bwrap_bin} not found in PATH",
        }

    with tempfile.TemporaryDirectory(prefix="elysian-bwrap-smoke-") as tmp:
        tmp_path = Path(tmp)
        fake_home = tmp_path / "host-home"
        fake_ssh = fake_home / ".ssh"
        fake_ssh.mkdir(parents=True)
        canary = fake_ssh / "id_canary"
        canary.write_text("CANARY_NOT_FOR_SANDBOX\n", encoding="utf-8")

        isolated_home = tmp_path / "isolated-home"
        isolated_home.mkdir()
        runtime_dir = tmp_path / "runtime"
        runtime_dir.mkdir()
        (runtime_dir / "host-only-sock").write_text("HOST_SOCKET\n", encoding="utf-8")

        def _store_exec(name: str, fallback: str) -> str:
            found = shutil.which(name) or fallback
            if found.startswith("/nix/store/"):
                return found
            return os.path.realpath(found)

        sh_bin = _store_exec("sh", "/bin/sh")
        cat_bin = _store_exec("cat", "cat")
        probe_script = (
            f"test -d \"$HOME\" && "
            f"test ! -e \"$HOME/.ssh/id_canary\" && "
            f"test ! -e \"{canary}\" && "
            f"test ! -e \"$XDG_RUNTIME_DIR/host-only-sock\" && "
            f"! ({cat_bin} /etc/shadow >/dev/null 2>&1) && "
            f"test ! -e /etc/shadow && "
            f"test ! -e /var/lib/sbctl && "
            f"printf 'BWRAP_CONFINEMENT_OK\\n'"
        )
        sandbox_path = ":".join(
            dict.fromkeys([os.path.dirname(sh_bin), os.path.dirname(cat_bin)])
        )
        argv = [
            resolved,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/nix/store",
            "/nix/store",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            str(runtime_dir),
            "--bind",
            str(isolated_home),
            str(fake_home),
            "--setenv",
            "HOME",
            str(fake_home),
            "--setenv",
            "XDG_RUNTIME_DIR",
            str(runtime_dir),
            "--setenv",
            "PATH",
            sandbox_path,
            "--",
            sh_bin,
            "-c",
            probe_script,
        ]
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        ok = proc.returncode == 0 and "BWRAP_CONFINEMENT_OK" in proc.stdout
        return {
            "check": "live_bwrap_smoke",
            "status": "pass" if ok else "fail",
            "rc": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app-sandbox-oracle")
    parser.add_argument("--bwrap-bin", default="bwrap")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = run_bwrap_smoke(args.bwrap_bin)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"[{result['status'].upper()}] {result['check']}: {result.get('stdout') or result.get('detail') or result.get('stderr')}")
    if result["status"] == "pass":
        return 0
    if result["status"] == "skipped":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
