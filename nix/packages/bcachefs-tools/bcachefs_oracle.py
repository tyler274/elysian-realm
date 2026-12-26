#!/usr/bin/env python3
"""Differential oracle for standalone GPL-2.0-only bcachefs-tools (DAB-1386).

Exercises userspace `bcachefs` subcommands (`format`, `show-super`, `fsck -n`,
and `fusemount`) against sparse temporary image files only. Never writes to
block devices and never embeds GPL-2.0 source code in kernel crates.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Sequence

SCHEMA = "bcachefs-oracle/v1"
LICENSE_SCHEMA = "elyos-license-boundary/v1"
REQUIRED_LICENSE = "GPL-2.0-only"
REQUIRED_ISOLATION = "userspace-standalone-only"
REQUIRED_KERNEL_POLICY = "forbidden"
MAX_IMAGE_MIB = 64 * 1024
DEFAULT_IMAGE_MIB = 64
MAX_LABEL_LEN = 32
DEFAULT_TIMEOUT_SECS = 60

LABEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
KEY_VALUE_RE = re.compile(r"^\s*([A-Za-z0-9_ ()/-]+?):\s*(.+?)\s*$")
ELYLD_COMMENT_RE = re.compile(rb"Linker: ElyLD\b")

REQUIRED_SUPER_KEYS = (
    "external uuid",
    "version",
    "block size",
    "bucket size",
)


class OracleError(ValueError):
    """Raised on invalid inputs, license-boundary violations, or corrupt output."""


def validate_license_boundary(doc: dict[str, Any]) -> None:
    """Fail closed unless `doc` enforces standalone GPL-2.0-only isolation."""
    if doc.get("schema") != LICENSE_SCHEMA:
        raise OracleError(f"unexpected license-boundary schema: {doc.get('schema')!r}")
    if doc.get("license") != REQUIRED_LICENSE:
        raise OracleError(f"unexpected bcachefs-tools license: {doc.get('license')!r}")
    if doc.get("isolation") != REQUIRED_ISOLATION:
        raise OracleError(f"invalid isolation mode: {doc.get('isolation')!r}")
    if doc.get("kernel_crate_reuse") != REQUIRED_KERNEL_POLICY:
        raise OracleError(
            f"kernel_crate_reuse must be {REQUIRED_KERNEL_POLICY!r}, got {doc.get('kernel_crate_reuse')!r}"
        )
    allowed = doc.get("allowed_kernel_licenses")
    if not isinstance(allowed, list) or not all(isinstance(x, str) for x in allowed):
        raise OracleError("allowed_kernel_licenses must be a string list")
    for lic in allowed:
        if "gpl" in lic.lower():
            raise OracleError(f"copyleft license forbidden in kernel crates: {lic!r}")


def validate_label(label: str) -> str:
    """Validate a filesystem label for safe argv passing."""
    if not label or len(label) > MAX_LABEL_LEN:
        raise OracleError(f"label length must be in 1..={MAX_LABEL_LEN}, got {len(label)}")
    if label.startswith("-") or not LABEL_RE.fullmatch(label):
        raise OracleError(f"invalid filesystem label: {label!r}")
    return label


def validate_image_size_mib(size_mib: int) -> int:
    """Validate sparse image size bounds."""
    if size_mib < 16 or size_mib > MAX_IMAGE_MIB:
        raise OracleError(f"image size must be in 16..={MAX_IMAGE_MIB} MiB, got {size_mib}")
    return size_mib


def validate_path_token(path: str, *, name: str) -> str:
    """Reject empty paths, NUL bytes, and flag-prefixed tokens."""
    if not path or "\x00" in path or path.startswith("-"):
        raise OracleError(f"invalid {name} path: {path!r}")
    return path


def build_command_plan(
    *,
    bcachefs_bin: str,
    image_path: str,
    mountpoint: str,
    label: str,
    block_size: int = 4096,
    bucket_size: str = "256k",
) -> dict[str, list[str]]:
    """Construct safe argv command arrays for format/show-super/fsck/fusemount."""
    exe = validate_path_token(bcachefs_bin, name="bcachefs_bin")
    img = validate_path_token(image_path, name="image_path")
    mnt = validate_path_token(mountpoint, name="mountpoint")
    lbl = validate_label(label)
    if block_size <= 0 or (block_size & (block_size - 1)) != 0 or block_size > 65536:
        raise OracleError(f"invalid block_size: {block_size}")
    if not re.fullmatch(r"[0-9]+[kKmMgG]?", bucket_size):
        raise OracleError(f"invalid bucket_size: {bucket_size!r}")

    return {
        "format": [
            exe,
            "format",
            "--force",
            f"--fs_label={lbl}",
            f"--block_size={block_size}",
            f"--bucket_size={bucket_size}",
            img,
        ],
        "show_super": [exe, "show-super", img],
        "fsck_check": [exe, "fsck", "-n", img],
        "fusemount": [exe, "fusemount", img, mnt],
    }


def parse_show_super(stdout: str) -> dict[str, str]:
    """Parse key/value pairs from `bcachefs show-super` output."""
    fields: dict[str, str] = {}
    for line in stdout.splitlines():
        if not line.strip() or line.lstrip().startswith(("(", "[")):
            continue
        m = KEY_VALUE_RE.match(line)
        if not m:
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if key and key not in fields:
            fields[key] = val
    return fields


def check_superblock_consistency(
    fields: dict[str, str],
    *,
    expected_label: str | None = None,
) -> list[str]:
    """Validate required fields and label parity in parsed `show-super` output."""
    issues: list[str] = []
    for key in REQUIRED_SUPER_KEYS:
        if key not in fields or not fields[key]:
            issues.append(f"missing required superblock field: {key}")
    if expected_label is not None:
        observed = fields.get("label") or fields.get("fs label")
        if observed != expected_label:
            issues.append(f"label mismatch: expected {expected_label!r}, observed {observed!r}")
    return issues


def classify_fsck_result(returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
    """Classify `bcachefs fsck -n` exit code without silencing real failures."""
    combined = (stdout + "\n" + stderr).lower()
    has_error_marker = any(tok in combined for tok in ("error", "corrupt", "invalid", "mismatch"))
    if returncode == 0 and not has_error_marker:
        status = "clean"
    elif returncode == 0 and has_error_marker:
        status = "warning"
    else:
        status = "failed"
    return {
        "returncode": returncode,
        "status": status,
        "has_error_marker": has_error_marker,
    }


def classify_elf_comment(comment_bytes: bytes | None) -> str:
    """Classify an ELF binary's `.comment` bytes as `elyld`, `non_elyld`, or `invalid`."""
    if comment_bytes is None:
        return "invalid"
    if ELYLD_COMMENT_RE.search(comment_bytes):
        return "elyld"
    return "non_elyld"


def _default_run(argv: Sequence[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def run_oracle(
    *,
    mode: str,
    bcachefs_bin: str,
    label: str,
    size_mib: int,
    allow_skip: bool,
    license_boundary: dict[str, Any],
    runner: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] = _default_run,
    which_fn: Callable[[str], str | None] = shutil.which,
    fuse_present: bool | None = None,
) -> dict[str, Any]:
    """Execute the oracle in `plan`, `probe`, or `live` mode."""
    validate_license_boundary(license_boundary)
    validate_label(label)
    validate_image_size_mib(size_mib)
    if mode not in ("plan", "probe", "live"):
        raise OracleError(f"unsupported mode: {mode!r}")

    has_bin = os.path.isfile(bcachefs_bin) or which_fn(bcachefs_bin) is not None
    has_fuse = Path("/dev/fuse").exists() if fuse_present is None else fuse_present

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": mode,
        "license_boundary": {
            "license": license_boundary["license"],
            "isolation": license_boundary["isolation"],
            "kernel_crate_reuse": license_boundary["kernel_crate_reuse"],
        },
        "capabilities": {
            "bcachefs_bin": bcachefs_bin,
            "bcachefs_available": has_bin,
            "fuse_available": has_fuse,
        },
        "status": "ok",
        "steps": {},
    }

    with tempfile.TemporaryDirectory(prefix="elysian-bcachefs-oracle-") as tmpdir:
        image_path = str(Path(tmpdir) / "test.bcachefs.img")
        mountpoint = str(Path(tmpdir) / "mnt")
        plan = build_command_plan(
            bcachefs_bin=bcachefs_bin,
            image_path=image_path,
            mountpoint=mountpoint,
            label=label,
        )
        report["plan"] = plan

        if mode == "plan":
            report["status"] = "planned"
            return report

        if not has_bin:
            if allow_skip:
                report["status"] = "skipped"
                report["reason"] = "bcachefs binary not available"
                return report
            raise OracleError(f"bcachefs binary not available: {bcachefs_bin}")

        if mode == "probe":
            ver = runner([bcachefs_bin, "version"], DEFAULT_TIMEOUT_SECS)
            report["steps"]["version"] = {
                "returncode": ver.returncode,
                "stdout": ver.stdout.strip(),
            }
            report["status"] = "ok" if ver.returncode == 0 else "failed"
            return report

        # live mode: create sparse file inside temp dir, never touch /dev/*
        Path(mountpoint).mkdir(parents=True, exist_ok=True)
        with open(image_path, "wb") as img_file:
            img_file.truncate(size_mib * 1024 * 1024)

        fmt_res = runner(plan["format"], DEFAULT_TIMEOUT_SECS)
        report["steps"]["format"] = {"returncode": fmt_res.returncode}
        if fmt_res.returncode != 0:
            report["status"] = "failed"
            report["steps"]["format"]["stderr"] = fmt_res.stderr.strip()
            return report

        sup_res = runner(plan["show_super"], DEFAULT_TIMEOUT_SECS)
        parsed = parse_show_super(sup_res.stdout) if sup_res.returncode == 0 else {}
        issues = check_superblock_consistency(parsed, expected_label=label)
        report["steps"]["show_super"] = {
            "returncode": sup_res.returncode,
            "fields": parsed,
            "issues": issues,
        }
        if sup_res.returncode != 0 or issues:
            report["status"] = "failed"
            return report

        fsck_res = runner(plan["fsck_check"], DEFAULT_TIMEOUT_SECS)
        fsck_info = classify_fsck_result(fsck_res.returncode, fsck_res.stdout, fsck_res.stderr)
        report["steps"]["fsck_check"] = fsck_info
        if fsck_info["status"] != "clean":
            report["status"] = "failed"
            return report

        if has_fuse:
            report["steps"]["fusemount"] = {"status": "available_not_mounted"}
        else:
            report["steps"]["fusemount"] = {"status": "skipped_no_dev_fuse"}

    return report


def default_license_boundary() -> dict[str, Any]:
    return {
        "schema": LICENSE_SCHEMA,
        "package": "bcachefs-tools",
        "license": REQUIRED_LICENSE,
        "upstream_repo": "https://github.com/koverstreet/bcachefs-tools",
        "isolation": REQUIRED_ISOLATION,
        "kernel_crate_reuse": REQUIRED_KERNEL_POLICY,
        "allowed_kernel_licenses": ["MIT", "Apache-2.0"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="bcachefs-tools differential oracle (DAB-1386)")
    ap.add_argument("--mode", choices=("plan", "probe", "live"), default="plan")
    ap.add_argument("--bcachefs-bin", default="bcachefs")
    ap.add_argument("--label", default="elyos-test")
    ap.add_argument("--size-mib", type=int, default=DEFAULT_IMAGE_MIB)
    ap.add_argument("--allow-skip", action="store_true")
    ap.add_argument("--license-boundary", type=Path, default=None)
    ap.add_argument("--report-out", type=Path, default=None)
    args = ap.parse_args(argv)

    boundary = (
        json.loads(args.license_boundary.read_text(encoding="utf-8"))
        if args.license_boundary is not None
        else default_license_boundary()
    )
    report = run_oracle(
        mode=args.mode,
        bcachefs_bin=args.bcachefs_bin,
        label=args.label,
        size_mib=args.size_mib,
        allow_skip=args.allow_skip,
        license_boundary=boundary,
    )
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out is not None:
        args.report_out.write_text(encoded, encoding="utf-8")
    else:
        sys.stdout.write(encoded)
    return 0 if report["status"] in ("ok", "planned", "skipped") else 1


if __name__ == "__main__":
    raise SystemExit(main())
