#!/usr/bin/env python3
"""Headless nested-SVM QEMU smoke harness for subhost-l1-image (DAB-1531).

Boots a scratch qcow2 overlay backed by l1-root.raw under OVMF UEFI and KVM
nested SVM, waits for `ELYSIAN_L1_BOOT_OK kvm=1 nested_svm=1` on the serial
console, and deletes every scratch artifact in a finally block.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

DEFAULT_SCRATCH_DIR = Path("/agents/elysian/host/tmp")
READY_MARKER = "ELYSIAN_L1_BOOT_OK kvm=1 nested_svm=1"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Boot L1 sub-host raw image under headless nested-SVM QEMU"
    )
    ap.add_argument(
        "--image",
        required=True,
        type=Path,
        help="Path to built l1-root.raw image (read-only backing file)",
    )
    ap.add_argument(
        "--ovmf-code",
        required=True,
        type=Path,
        help="Path to OVMF_CODE.fd",
    )
    ap.add_argument(
        "--ovmf-vars",
        required=True,
        type=Path,
        help="Path to OVMF_VARS.fd template (copied to scratch dir)",
    )
    ap.add_argument(
        "--qemu-bin",
        default="qemu-system-x86_64",
        help="Path or name of qemu-system-x86_64",
    )
    ap.add_argument(
        "--qemu-img-bin",
        default="qemu-img",
        help="Path or name of qemu-img",
    )
    ap.add_argument(
        "--scratch-dir",
        type=Path,
        default=DEFAULT_SCRATCH_DIR,
        help="Scratch parent directory (must not be /tmp or /var/tmp)",
    )
    ap.add_argument("--memory-mib", type=int, default=2048)
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--timeout-secs", type=int, default=150)
    ap.add_argument("--dry-run", action="store_true")
    return ap.parse_args(argv)


def validate_scratch_dir(scratch_dir: Path) -> None:
    s = str(scratch_dir)
    if s == "/tmp" or s.startswith("/tmp/") or s == "/var/tmp" or s.startswith("/var/tmp/"):
        raise ValueError(f"refusing /tmp scratch directory: {scratch_dir}")
    if ".." in scratch_dir.parts:
        raise ValueError(f"refusing traversal in scratch directory: {scratch_dir}")


def build_qemu_cmd(
    *,
    qemu_bin: str,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    overlay_qcow2: Path,
    memory_mib: int,
    smp: int,
) -> list[str]:
    return [
        qemu_bin,
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host,+svm",
        "-smp",
        str(smp),
        "-m",
        str(memory_mib),
        "-nographic",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={ovmf_vars_copy}",
        "-drive",
        f"file={overlay_qcow2},format=qcow2,if=virtio",
        "-nic",
        "user,model=virtio-net-pci",
    ]


def run_smoke(args: argparse.Namespace) -> int:
    validate_scratch_dir(args.scratch_dir)
    for label, path in (
        ("image", args.image),
        ("ovmf-code", args.ovmf_code),
        ("ovmf-vars", args.ovmf_vars),
    ):
        if not path.is_file():
            print(f"ERROR: missing {label}: {path}", file=sys.stderr)
            return 2

    if args.dry_run:
        cmd = build_qemu_cmd(
            qemu_bin=args.qemu_bin,
            ovmf_code=args.ovmf_code,
            ovmf_vars_copy=args.scratch_dir / "OVMF_VARS.fd",
            overlay_qcow2=args.scratch_dir / "l1-overlay.qcow2",
            memory_mib=args.memory_mib,
            smp=args.smp,
        )
        print("DRY_RUN_OK")
        print("CMD=" + " ".join(cmd))
        return 0

    args.scratch_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="smoke-l1-", dir=args.scratch_dir
    ) as td:
        tmp = Path(td)
        vars_copy = tmp / "OVMF_VARS.fd"
        overlay = tmp / "l1-overlay.qcow2"
        shutil.copyfile(args.ovmf_vars, vars_copy)
        vars_copy.chmod(0o600)

        subprocess.run(
            [
                args.qemu_img_bin,
                "create",
                "-f",
                "qcow2",
                "-F",
                "raw",
                "-b",
                str(args.image.resolve()),
                str(overlay),
            ],
            check=True,
        )

        cmd = build_qemu_cmd(
            qemu_bin=args.qemu_bin,
            ovmf_code=args.ovmf_code,
            ovmf_vars_copy=vars_copy,
            overlay_qcow2=overlay,
            memory_mib=args.memory_mib,
            smp=args.smp,
        )

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )
        deadline = time.monotonic() + args.timeout_secs
        matched_line = None
        captured_tail: list[str] = []
        try:
            assert proc.stdout is not None
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                stripped = line.rstrip("\r\n")
                captured_tail.append(stripped)
                if len(captured_tail) > 60:
                    captured_tail.pop(0)
                if READY_MARKER in stripped:
                    matched_line = stripped
                    break
                if "ELYSIAN_L1_BOOT_OK " in stripped:
                    matched_line = stripped
                    break
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

        if matched_line == READY_MARKER or (
            matched_line is not None and READY_MARKER in matched_line
        ):
            print(f"SMOKE_PASS: {matched_line}")
            return 0

        print(f"SMOKE_FAIL: marker={matched_line!r}", file=sys.stderr)
        for ln in captured_tail[-30:]:
            print(f"  {ln}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    return run_smoke(parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
