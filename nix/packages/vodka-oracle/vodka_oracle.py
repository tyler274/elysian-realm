#!/usr/bin/env python3
"""Headless verification oracle for elysian.gaming.vodka (DAB-748).

Exercises:
1. elysian-vodka-check self-test
2. Live unprivileged bubblewrap confinement (RO game dir + blocked ~/.ssh / /etc/shadow)
3. Live vulkaninfo parser smoke test (rejects CPU software renderers)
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


def run_cmd(argv: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, env=env, check=False)


def check_bwrap_confinement(bwrap_bin: str) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="vodka-bwrap-oracle-") as td:
        root = Path(td)
        game_dir = root / "game"
        fake_ssh = root / "ssh"
        game_dir.mkdir()
        fake_ssh.mkdir()
        (game_dir / "title.bin").write_bytes(b"readonly-game-fixture")
        (fake_ssh / "id_test").write_text("CANARY-SECRET\n", encoding="utf-8")

        base_args = [
            bwrap_bin,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home/vodka",
            "--ro-bind",
            "/nix/store",
            "/nix/store",
            "--ro-bind",
            str(game_dir),
            "/game",
            "--chdir",
            "/game",
        ]
        sh_raw = shutil.which("sh") or "/bin/sh"
        sh_bin = os.path.realpath(sh_raw)
        # Verify read-only game dir rejects writes (POSIX builtin redirection).
        ro_write = run_cmd(base_args + ["--", sh_bin, "-c", "echo x > /game/write_attempt"])
        ro_blocked = ro_write.returncode != 0 and not (game_dir / "write_attempt").exists()

        # Verify sensitive paths are absent inside the sandbox.
        probe_cmd = (
            f"[ ! -e {fake_ssh / 'id_test'} ] && "
            "[ ! -e /etc/shadow ] && "
            "[ ! -e /var/lib/sbctl ]"
        )
        sens = run_cmd(base_args + ["--", sh_bin, "-c", probe_cmd])
        sensitive_blocked = sens.returncode == 0

        # Also verify the read-only game fixture IS readable inside /game.
        ro_read = run_cmd(base_args + ["--", sh_bin, "-c", "[ -r /game/title.bin ]"])
        ro_readable = ro_read.returncode == 0

        ok = ro_blocked and sensitive_blocked and ro_readable
        return {
            "ok": ok,
            "ro_game_dir_readable": ro_readable,
            "ro_game_dir_blocked_write": ro_blocked,
            "sensitive_paths_blocked": sensitive_blocked,
            "ro_write_rc": ro_write.returncode,
            "sensitive_probe_rc": sens.returncode,
        }


def check_vulkaninfo(checker_bin: str, vulkaninfo_bin: str) -> dict[str, object]:
    vi = run_cmd([vulkaninfo_bin, "--summary"])
    if vi.returncode != 0:
        # Try full output if --summary failed for any reason.
        vi = run_cmd([vulkaninfo_bin])
    if vi.returncode != 0:
        return {"ok": False, "reason": f"vulkaninfo failed rc={vi.returncode}", "stderr": vi.stderr[:240]}
    proc = subprocess.run(
        [checker_bin, "parse-vulkaninfo"],
        input=vi.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {"ok": False, "reason": f"checker failed rc={proc.returncode}", "stderr": proc.stderr[:240]}
    parsed = json.loads(proc.stdout)
    # On CPU Lavapipe hosts, readiness MUST honestly be false with SoftwareRenderer.
    sw_ok = True
    if parsed.get("is_software_renderer"):
        sw_ok = (parsed.get("ready") is False) and ("SoftwareRenderer" in parsed.get("failures", []))
    return {"ok": sw_ok, "parsed": parsed}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Elysia Vodka gaming stack headless oracle")
    ap.add_argument("--checker", required=True, help="Path to elysian-vodka-check binary")
    ap.add_argument("--bwrap", default=shutil.which("bwrap") or "", help="Path to bubblewrap binary")
    ap.add_argument("--vulkaninfo", default=shutil.which("vulkaninfo") or "", help="Path to vulkaninfo binary")
    args = ap.parse_args(argv)

    results: dict[str, object] = {"schema": "elysian-vodka-oracle/v1"}

    st = run_cmd([args.checker, "self-test"])
    st_ok = st.returncode == 0
    results["self_test"] = json.loads(st.stdout) if st_ok else {"ok": False, "stderr": st.stderr[:240]}

    if args.bwrap and os.path.exists(args.bwrap):
        bwrap_res = check_bwrap_confinement(args.bwrap)
    else:
        bwrap_res = {"ok": False, "reason": "bwrap binary not found"}
    results["bwrap_confinement"] = bwrap_res

    if args.vulkaninfo and os.path.exists(args.vulkaninfo):
        vi_res = check_vulkaninfo(args.checker, args.vulkaninfo)
    else:
        vi_res = {"ok": False, "reason": "vulkaninfo binary not found"}
    results["vulkaninfo_smoke"] = vi_res

    all_ok = bool(st_ok and bwrap_res.get("ok") and vi_res.get("ok"))
    results["all_ok"] = all_ok
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
