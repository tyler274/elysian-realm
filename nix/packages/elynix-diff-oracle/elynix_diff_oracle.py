#!/usr/bin/env python3
"""Black-box differential oracle: host Nix vs clean-room ElyNix.

Compares byte-for-byte NAR dumps, Nix-Base32 SHA-256 digests, store paths,
and real `/nix/store/*.drv` ATerm roundtrips against the compiled `diff_probe`
example from `crates/build/elynix/elynix-narinfo`.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Sequence

SCHEMA = "elynix-diff-oracle/v1"


def _run(cmd: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, capture_output=True, check=False)


def run_live_diff(probe_bin: str, max_drvs: int = 10) -> dict[str, Any]:
    """Run live black-box differential comparisons against host `nix`."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})

    nix_store = shutil.which("nix-store")
    nix_hash = shutil.which("nix-hash")
    if not nix_store or not nix_hash:
        return {
            "schema": SCHEMA,
            "mode": "offline-skip",
            "host_nix_available": False,
            "all_ok": True,
            "passed": 0,
            "failed": 0,
            "checks": [],
        }

    with tempfile.TemporaryDirectory(prefix="elynix-diff-") as td:
        # Build a realistic fixture tree: nested dir, executable script, symlink, regular file.
        tree = os.path.join(td, "tree")
        os.makedirs(os.path.join(tree, "bin"))
        with open(os.path.join(tree, "bin", "hello"), "wb") as fh:
            fh.write(b"#!/bin/sh\necho elynix\n")
        os.chmod(os.path.join(tree, "bin", "hello"), 0o755)
        with open(os.path.join(tree, "README"), "wb") as fh:
            fh.write(b"clean-room nar differential fixture\n")
        os.symlink("bin/hello", os.path.join(tree, "run"))

        # 1. Host nix-store --dump vs elynix nar-stats & nar-roundtrip.
        dump = _run([nix_store, "--dump", tree])
        if dump.returncode != 0:
            add("host_nix_store_dump", False, dump.stderr.decode("utf-8", "replace"))
        else:
            nar_path = os.path.join(td, "tree.nar")
            with open(nar_path, "wb") as fh:
                fh.write(dump.stdout)
            host_len = len(dump.stdout)
            host_hex = hashlib.sha256(dump.stdout).hexdigest()
            nh = _run([nix_hash, "--type", "sha256", "--base32", "--flat", nar_path])
            host_b32 = nh.stdout.decode("utf-8").strip()

            p_stats = _run([probe_bin, "nar-stats", tree])
            stats_out = p_stats.stdout.decode("utf-8", "replace").strip().split()
            stats_ok = (
                p_stats.returncode == 0
                and len(stats_out) == 3
                and int(stats_out[0]) == host_len
                and stats_out[1] == host_hex
                and stats_out[2] == host_b32
            )
            add(
                "nar_stream_hash_matches_host_nix",
                stats_ok,
                f"len={host_len} b32={host_b32} got={stats_out}",
            )

            p_rt = _run([probe_bin, "nar-roundtrip", nar_path])
            rt_out = p_rt.stdout.decode("utf-8", "replace").strip().split()
            rt_ok = (
                p_rt.returncode == 0
                and len(rt_out) == 2
                and int(rt_out[0]) == host_len
                and rt_out[1] == host_b32
            )
            add(
                "nar_decode_reencode_byte_identical",
                rt_ok,
                f"len={host_len} b32={host_b32} got={rt_out}",
            )

        # 2. Single-file NAR dump comparison.
        single = os.path.join(td, "single.txt")
        with open(single, "wb") as fh:
            fh.write(b"abc12345")  # exact 8-byte boundary (zero padding)
        dump_s = _run([nix_store, "--dump", single])
        if dump_s.returncode == 0:
            host_s_hex = hashlib.sha256(dump_s.stdout).hexdigest()
            ps = _run([probe_bin, "nar-stats", single])
            s_out = ps.stdout.decode("utf-8", "replace").strip().split()
            add(
                "nar_single_aligned_file_matches",
                ps.returncode == 0
                and len(s_out) == 3
                and int(s_out[0]) == len(dump_s.stdout)
                and s_out[1] == host_s_hex,
                f"len={len(dump_s.stdout)} hex={host_s_hex[:16]} got={s_out}",
            )

        # 3. Host `nix-store --add-fixed` vs elynix `text_store_path` (via nix eval builtins.toFile if available).
        nix_bin = shutil.which("nix")
        if nix_bin:
            txt_path = os.path.join(td, "hello.txt")
            with open(txt_path, "wb") as fh:
                fh.write(b"elynix-text-path-vector\n")
            ne = _run(
                [
                    nix_bin,
                    "eval",
                    "--raw",
                    "--offline",
                    "--expr",
                    'builtins.toFile "hello.txt" "elynix-text-path-vector\n"',
                ]
            )
            if ne.returncode == 0:
                host_sp = ne.stdout.decode("utf-8").strip()
                pe = _run([probe_bin, "text-path", "hello.txt", txt_path])
                got_sp = pe.stdout.decode("utf-8", "replace").strip()
                add(
                    "text_store_path_matches_builtins_toFile",
                    pe.returncode == 0 and got_sp == host_sp,
                    f"host={host_sp} got={got_sp}",
                )

        # 4. Real `/nix/store/*.drv` ATerm roundtrip.
        drv_files = sorted(glob.glob("/nix/store/*.drv"))[:max_drvs]
        drv_ok = 0
        drv_fail = 0
        last_err = ""
        for drv in drv_files:
            # Skip binary/non-UTF-8 files if any appear.
            pr = _run([probe_bin, "drv-roundtrip", drv])
            if pr.returncode == 0:
                drv_ok += 1
            else:
                drv_fail += 1
                last_err = f"{drv}: {pr.stderr.decode('utf-8', 'replace').strip()}"
        if drv_files:
            add(
                "real_store_drv_aterm_roundtrip",
                drv_fail == 0,
                f"ok={drv_ok}/{len(drv_files)}" + (f" err={last_err}" if last_err else ""),
            )

    passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    return {
        "schema": SCHEMA,
        "mode": "live-host-nix",
        "host_nix_available": True,
        "all_ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "checks": checks,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ElyNix vs host Nix black-box differential oracle")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan", help="Emit oracle plan JSON")
    p_run = sub.add_parser("run", help="Run live differential checks")
    p_run.add_argument("--probe", required=True, help="Path to compiled diff_probe binary")
    p_run.add_argument("--max-drvs", type=int, default=10, help="Max real /nix/store/*.drv files")
    p_run.add_argument("--out-json", help="Optional JSON output path")

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        print(
            json.dumps(
                {
                    "schema": SCHEMA,
                    "checks": [
                        "nar_stream_hash_matches_host_nix",
                        "nar_decode_reencode_byte_identical",
                        "nar_single_aligned_file_matches",
                        "text_store_path_matches_builtins_toFile",
                        "real_store_drv_aterm_roundtrip",
                    ],
                },
                indent=2,
            )
        )
        return 0

    report = run_live_diff(args.probe, max_drvs=args.max_drvs)
    rendered = json.dumps(report, indent=2)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    print(rendered)
    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
