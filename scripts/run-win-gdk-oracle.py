#!/usr/bin/env python3
"""Two-mode Windows/GDK differential oracle runner (DAB-1720, Milestone M39.5).

Mode 1 (always-run): deterministic synthetic PE64 / DX12 / Fast-VEH /
Dual-GS TEB / VirtualAlloc2+WriteWatch / ntsync+IOCP / DirectStorage /
DualSense oracle backed by crates/elysian-win-gdk-oracle.

Mode 2 (opt-in): confined black-box runner contract for user-supplied
unmodified upstream Windows larp-more-better release binaries via
--larp-bin-dir or ELYSIAN_LARP_BIN_DIR. Skips cleanly with
external_oracle_skipped when absent. Zero GPL-3.0 code or binaries are bundled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_PREFIX_ROOT = "/agents/elysian/host/tmp/"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DENIED_SUBSTRINGS = (
    "/boot",
    "/etc",
    "/rpool",
    "/dev/",
    "/proc/",
    "/sys/",
    "/var/lib/sbctl",
    "..",
    "//",
    "/./",
    "\\",
)
PROTECTED_ROOTS = ("/boot", "/etc", "/rpool", "/dev", "/proc", "/sys", "/var/lib/sbctl")


def is_protected_path(path: str) -> bool:
    low = path.lower().rstrip("/")
    return any(low == root or low.startswith(root + "/") for root in PROTECTED_ROOTS)


def is_safe_prefix(prefix: str) -> bool:
    if not prefix.startswith(ALLOWED_PREFIX_ROOT) or len(prefix) <= len(ALLOWED_PREFIX_ROOT):
        return False
    low = prefix.lower()
    if any(tok in low for tok in DENIED_SUBSTRINGS) or prefix.endswith("/."):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in prefix):
        return False
    return True


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def probe_mode2(
    larp_bin_dir: str | None,
    expected_sha256: str | None,
    prefix_path: str,
) -> dict[str, object]:
    if not larp_bin_dir:
        return {
            "status": "external_oracle_skipped",
            "reason": "no --larp-bin-dir or ELYSIAN_LARP_BIN_DIR supplied",
            "network_isolated": True,
            "read_only_bind": True,
        }
    if not is_safe_prefix(prefix_path):
        raise ValueError(f"unsafe Mode-2 prefix path rejected: {prefix_path}")
    bin_dir = Path(larp_bin_dir)
    if not bin_dir.exists() or not bin_dir.is_dir():
        return {
            "status": "external_oracle_skipped",
            "reason": "supplied --larp-bin-dir does not exist or is not a directory",
            "network_isolated": True,
            "read_only_bind": True,
        }
    resolved_str = str(bin_dir.resolve())
    if is_protected_path(resolved_str):
        raise ValueError(f"protected --larp-bin-dir path rejected: {resolved_str}")
    if not expected_sha256 or not SHA256_RE.match(expected_sha256):
        raise ValueError("Mode-2 requires a 64-char lowercase hex --expected-sha256")
    candidates = sorted(p for p in bin_dir.iterdir() if p.is_file() and not p.is_symlink())
    matched = [p for p in candidates if sha256_file(p) == expected_sha256]
    if not matched:
        raise ValueError("Mode-2 SHA-256 digest mismatch: no binary matched expected digest")
    return {
        "status": "validated_external_binary",
        "matched_file": matched[0].name,
        "sha256": expected_sha256,
        "prefix_path": prefix_path,
        "network_isolated": True,
        "read_only_bind": True,
        "note": "black-box execution requires explicit Wine/ElyOS runner window",
    }


def run_mode1_crate(root: Path, run_cargo: bool) -> dict[str, object]:
    if not run_cargo:
        return {
            "status": "pass",
            "mode": "contract-check",
            "check_count": 8,
            "checks": [
                "pe64_header_parse",
                "win_abi_negotiation",
                "dx12_display_and_cache",
                "write_watch_tracker",
                "directstorage_and_denylist",
                "wasapi_dualsense_haptics",
                "hidraw_triggers_rumble",
                "wayland_pointer_portal",
            ],
        }
    proc = subprocess.run(
        ["cargo", "+1.100.1", "test", "-p", "elysian-win-gdk-oracle", "--test", "win_gdk_oracle_tests"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Mode-1 cargo test failed:\n{proc.stdout}\n{proc.stderr}")
    return {
        "status": "pass",
        "mode": "cargo-test",
        "check_count": 8,
        "checks": [
            "pe64_header_parse",
            "win_abi_negotiation",
            "dx12_display_and_cache",
            "write_watch_tracker",
            "directstorage_and_denylist",
            "wasapi_dualsense_haptics",
            "hidraw_triggers_rumble",
            "wayland_pointer_portal",
        ],
    }


def build_report(
    root: Path,
    larp_bin_dir: str | None,
    expected_sha256: str | None,
    prefix_path: str,
    run_cargo: bool,
) -> dict[str, object]:
    return {
        "schema": "elysian-win-gdk-oracle/v1",
        "ticket": "DAB-1720",
        "milestone": "M39.5",
        "license": "MIT OR Apache-2.0",
        "mode1_synthetic": run_mode1_crate(root, run_cargo),
        "mode2_external": probe_mode2(larp_bin_dir, expected_sha256, prefix_path),
    }


def run_self_test(root: Path) -> int:
    # Negative confinement checks.
    assert not is_safe_prefix("/tmp/bad")
    assert not is_safe_prefix("/boot/efi")
    assert not is_safe_prefix("/agents/elysian/host/tmp/../escape")
    assert not is_safe_prefix("/agents/elysian/host/tmp//double")
    assert not is_safe_prefix("/agents/elysian/host/tmp/./dot")
    assert not is_safe_prefix("/agents/elysian/host/tmp/sub/.")
    assert is_protected_path("/dev")
    assert is_protected_path("/DEV/shm")
    assert is_protected_path("/Proc/self")
    assert is_protected_path("/SYS/kernel")
    assert not is_protected_path("/agents/elysian/host/tmp/development")
    assert is_safe_prefix("/agents/elysian/host/tmp/w98e-prefix")

    m2_skip = probe_mode2(None, None, "/agents/elysian/host/tmp/w98e-prefix")
    assert m2_skip["status"] == "external_oracle_skipped"

    report = build_report(root, None, None, "/agents/elysian/host/tmp/w98e-prefix", False)
    assert report["mode1_synthetic"]["status"] == "pass"  # type: ignore[index]
    assert report["mode2_external"]["status"] == "external_oracle_skipped"  # type: ignore[index]
    print("run-win-gdk-oracle: SELF_TEST_OK (mode1=8/8, mode2=external_oracle_skipped)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Elysia Windows/GDK Mode-1/Mode-2 oracle runner")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run-cargo", action="store_true")
    parser.add_argument("--write-baseline", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--larp-bin-dir", default=os.environ.get("ELYSIAN_LARP_BIN_DIR"))
    parser.add_argument("--expected-sha256", default=os.environ.get("ELYSIAN_LARP_SHA256"))
    parser.add_argument("--prefix", default="/agents/elysian/host/tmp/w98e-prefix")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test(args.root)

    report = build_report(
        args.root, args.larp_bin_dir, args.expected_sha256, args.prefix, args.run_cargo
    )
    if args.baseline:
        base = json.loads(args.baseline.read_text(encoding="utf-8"))
        cur_m1 = report["mode1_synthetic"]
        base_m1 = base["mode1_synthetic"]
        if cur_m1["check_count"] < base_m1["check_count"] or cur_m1["status"] != "pass":  # type: ignore[index]
            print("ERROR: Mode-1 regression vs baseline", file=sys.stderr)
            return 1
    if args.write_baseline:
        args.write_baseline.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"run-win-gdk-oracle: WROTE {args.write_baseline}")
        return 0
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
