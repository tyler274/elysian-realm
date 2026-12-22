#!/usr/bin/env python3
"""Black-box differential oracle for `elynix-store` vs host `nix` 2.35.6."""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def nix_wire_string_hex(text: str) -> str:
    """Encodes a string using Nix's LE u64 length + zero-padded 8-byte wire format."""
    raw = text.encode("utf-8")
    pad = (8 - (len(raw) % 8)) % 8
    return (struct.pack("<Q", len(raw)) + raw + (b"\x00" * pad)).hex()


def run_probe(probe: str, *args: str) -> dict:
    proc = subprocess.run(
        [probe, *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"store_probe failed ({proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def check_live_store_path(probe: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
        tf.write("elynix-store-diff-probe\n")
        tmp_path = Path(tf.name)
    try:
        proc = subprocess.run(
            ["nix-store", "--add", str(tmp_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        host_store_path = proc.stdout.strip()
    finally:
        tmp_path.unlink(missing_ok=True)

    got = run_probe(probe, "validate-path", host_store_path)
    if not got.get("valid"):
        raise AssertionError(f"probe rejected real host store path {host_store_path}: {got}")

    # Negative check: invalid base32 char / traversal must be rejected.
    for bad in [
        "/nix/store/short-bad",
        "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-badchar",
        "/nix/store/00000000000000000000000000000000-../escape",
    ]:
        res = run_probe(probe, "validate-path", bad)
        if res.get("valid"):
            raise AssertionError(f"probe accepted invalid store path {bad}")


def check_wire_framing(probe: str) -> None:
    for sample in ["", "a", "12345678", "/nix/store/00000000000000000000000000000000-demo"]:
        want_hex = nix_wire_string_hex(sample)
        got = run_probe(probe, "wire-roundtrip", sample)
        if got.get("hex") != want_hex:
            raise AssertionError(f"wire framing mismatch for {sample!r}: {got} != {want_hex}")


def check_gc_cycles(probe: str) -> None:
    got = run_probe(probe, "gc-cycle-check")
    want = {"live_count": 2, "dead_count": 1, "freed_bytes": 400}
    if got != want:
        raise AssertionError(f"gc-cycle-check mismatch: got {got}, want {want}")


def cmd_run(args: argparse.Namespace) -> int:
    check_live_store_path(args.probe)
    print("PASS live_store_path_and_negatives")
    check_wire_framing(args.probe)
    print("PASS daemon_wire_framing")
    check_gc_cycles(args.probe)
    print("PASS gc_cycle_safety")
    print("SUMMARY: 3/3 passed, 0 failed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run", help="run differential store checks")
    run_p.add_argument("--probe", required=True, help="path to store_probe binary")
    args = parser.parse_args()
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
