#!/usr/bin/env python3
"""Headless OVMF + swtpm QEMU smoke harness for subhost-l1-image (DAB-1531, DAB-1540, DAB-1586).

Boots a scratch qcow2 overlay backed by l1-root.raw under OVMF UEFI, TPM 2.0
(swtpm), and KVM nested SVM:
  - In default `elysia` mode, verifies PhiLia093 detects TPM2, lists both the
    Elysia default entry and the Linux 6.18 fallback entry, times out into
    Elysia, and emits Elysia's serial boot banner.
  - In `linux` mode (or with `--verify-ssh`), selects the Linux 6.18 fallback
    entry from the PhiLia093 serial menu, waits for
    `ELYSIAN_L1_BOOT_OK kvm=1 nested_svm=1`, and optionally injects an ephemeral
    ED25519 key via a read-only FAT seed image to verify loopback SSH.
Deletes every scratch artifact in a finally block.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

DEFAULT_SCRATCH_DIR = Path("/agents/elysian/host/tmp")
READY_MARKER = "ELYSIAN_L1_BOOT_OK kvm=1 nested_svm=1"
SSH_READY_MARKER = "ELYSIAN_L1_SSH_OK kvm=1 nested_svm=1"
MENU_ENTRY_RE = re.compile(r"\[(\d+)\]\s+(.*)")
ELYSIA_CHECKS = (
    (
        r"security posture: .*tpm2_pcr_banks=0x0000000[1-9a-f]",
        "PhiLia093 security posture with TPM2 PCR banks",
    ),
    (r"Boot Menu:", "PhiLia093 basic serial boot menu"),
    (r"\[\d+\]\s+Elysia \(Default\)", "Elysia default menu entry"),
    (r"\[\d+\]\s+NixOS Linux 6\.18", "Linux 6.18 fallback menu entry"),
    (
        r'\[elysia-uefi\] cmdline="elysia\.uefi=philia093-l1"',
        "Elysia UEFI LoadOptions handoff",
    ),
    (r"\[elysia-x86_64\]", "Elysia kernel serial banner"),
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Boot L1 sub-host raw image under headless OVMF + swtpm QEMU"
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
        "--swtpm-bin",
        default="swtpm",
        help="Path or name of swtpm (TPM 2.0 emulator)",
    )
    ap.add_argument(
        "--mkfs-vfat-bin",
        default="mkfs.vfat",
        help="Path or name of mkfs.vfat (used with --verify-ssh)",
    )
    ap.add_argument(
        "--mcopy-bin",
        default="mcopy",
        help="Path or name of mcopy (used with --verify-ssh)",
    )
    ap.add_argument(
        "--ssh-keygen-bin",
        default="ssh-keygen",
        help="Path or name of ssh-keygen (used with --verify-ssh)",
    )
    ap.add_argument(
        "--ssh-bin",
        default="ssh",
        help="Path or name of ssh (used with --verify-ssh)",
    )
    ap.add_argument(
        "--scratch-dir",
        type=Path,
        default=DEFAULT_SCRATCH_DIR,
        help="Scratch parent directory (must not be /tmp or /var/tmp)",
    )
    ap.add_argument(
        "--boot-mode",
        choices=("elysia", "linux"),
        default="elysia",
        help="Boot target: default Elysia entry or Linux 6.18 fallback (--verify-ssh implies linux)",
    )
    ap.add_argument("--memory-mib", type=int, default=2048)
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--timeout-secs", type=int, default=150)
    ap.add_argument("--ssh-timeout-secs", type=int, default=60)
    ap.add_argument("--verify-ssh", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    return ap.parse_args(argv)


def validate_no_commas(label: str, path: Path) -> None:
    if "," in str(path):
        raise ValueError(f"refusing comma in QEMU {label} path: {path}")


def validate_scratch_dir(scratch_dir: Path) -> None:
    s = str(scratch_dir)
    if s == "/tmp" or s.startswith("/tmp/") or s == "/var/tmp" or s.startswith("/var/tmp/"):
        raise ValueError(f"refusing /tmp scratch directory: {scratch_dir}")
    if ".." in scratch_dir.parts:
        raise ValueError(f"refusing traversal in scratch directory: {scratch_dir}")
    validate_no_commas("scratch-dir", scratch_dir)


def pick_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def parse_menu_entry_index(line: str, needle: str) -> int | None:
    match = MENU_ENTRY_RE.search(line)
    if not match:
        return None
    if needle.lower() in match.group(2).lower():
        return int(match.group(1))
    return None


def verify_elysia_serial(serial_text: str) -> list[str]:
    failures: list[str] = []
    for pattern, desc in ELYSIA_CHECKS:
        if not re.search(pattern, serial_text, re.MULTILINE):
            failures.append(f"missing {desc} (pattern: {pattern})")
    return failures


def create_seed_image(
    *,
    seed_img: Path,
    authorized_keys: Path,
    mkfs_vfat_bin: str,
    mcopy_bin: str,
) -> None:
    # 2 MiB sparse FAT image labeled ELYSIANSEED (11-char FAT limit).
    with seed_img.open("wb") as fh:
        fh.truncate(2 * 1024 * 1024)
    subprocess.run(
        [mkfs_vfat_bin, "-n", "ELYSIANSEED", str(seed_img)],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        [mcopy_bin, "-i", str(seed_img), str(authorized_keys), "::authorized_keys"],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def build_swtpm_cmd(
    *,
    swtpm_bin: str,
    tpm_dir: Path,
    tpm_sock: Path,
    swtpm_log: Path,
) -> list[str]:
    for label, p in (
        ("tpm-dir", tpm_dir),
        ("tpm-sock", tpm_sock),
        ("swtpm-log", swtpm_log),
    ):
        validate_no_commas(label, p)
    return [
        swtpm_bin,
        "socket",
        "--tpm2",
        "--tpmstate",
        f"dir={tpm_dir}",
        "--ctrl",
        f"type=unixio,path={tpm_sock}",
        "--log",
        f"file={swtpm_log},level=1",
    ]


def build_qemu_cmd(
    *,
    qemu_bin: str,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    overlay_qcow2: Path,
    memory_mib: int,
    smp: int,
    tpm_sock: Path | None = None,
    seed_img: Path | None = None,
    ssh_forward_port: int | None = None,
) -> list[str]:
    for label, p in (
        ("ovmf-code", ovmf_code),
        ("ovmf-vars", ovmf_vars_copy),
        ("overlay", overlay_qcow2),
    ):
        validate_no_commas(label, p)
    cmd = [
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
    ]
    if tpm_sock is not None:
        validate_no_commas("tpm-sock", tpm_sock)
        cmd.extend(
            [
                "-chardev",
                f"socket,id=chrtpm,path={tpm_sock}",
                "-tpmdev",
                "emulator,id=tpm0,chardev=chrtpm",
                "-device",
                "tpm-crb,tpmdev=tpm0",
            ]
        )
    if seed_img is not None:
        validate_no_commas("seed-img", seed_img)
        cmd.extend(
            [
                "-drive",
                f"file={seed_img},format=raw,if=virtio,readonly=on",
            ]
        )
    if ssh_forward_port is not None:
        cmd.extend(
            [
                "-netdev",
                f"user,id=l1net,hostfwd=tcp:127.0.0.1:{ssh_forward_port}-:22",
                "-device",
                "virtio-net-pci,netdev=l1net",
            ]
        )
    else:
        cmd.extend(["-nic", "user,model=virtio-net-pci"])
    return cmd


def verify_ssh_kvm(
    *,
    ssh_bin: str,
    priv_key: Path,
    port: int,
    timeout_secs: int,
) -> tuple[bool, str]:
    remote_cmd = (
        "test -c /dev/kvm && "
        "nested=$(cat /sys/module/kvm_amd/parameters/nested) && "
        'echo "ELYSIAN_L1_SSH_OK kvm=1 nested_svm=$nested"'
    )
    deadline = time.monotonic() + timeout_secs
    last_out = ""
    while time.monotonic() < deadline:
        res = subprocess.run(
            [
                ssh_bin,
                "-i",
                str(priv_key),
                "-p",
                str(port),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "elysian@127.0.0.1",
                remote_cmd,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and SSH_READY_MARKER in res.stdout:
            return True, res.stdout.strip()
        last_out = (res.stdout + res.stderr).strip()
        time.sleep(1.0)
    return False, last_out


def terminate_proc(proc: subprocess.Popen[str] | subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_smoke(args: argparse.Namespace) -> int:
    validate_scratch_dir(args.scratch_dir)
    for label, path in (
        ("image", args.image),
        ("ovmf-code", args.ovmf_code),
        ("ovmf-vars", args.ovmf_vars),
    ):
        validate_no_commas(label, path)
        if not path.is_file():
            print(f"ERROR: missing {label}: {path}", file=sys.stderr)
            return 2

    effective_mode = "linux" if args.verify_ssh else args.boot_mode

    if args.dry_run:
        tpm_sock = args.scratch_dir / "swtpm.sock"
        swtpm_cmd = build_swtpm_cmd(
            swtpm_bin=args.swtpm_bin,
            tpm_dir=args.scratch_dir / "tpm",
            tpm_sock=tpm_sock,
            swtpm_log=args.scratch_dir / "swtpm.log",
        )
        cmd = build_qemu_cmd(
            qemu_bin=args.qemu_bin,
            ovmf_code=args.ovmf_code,
            ovmf_vars_copy=args.scratch_dir / "OVMF_VARS.fd",
            overlay_qcow2=args.scratch_dir / "l1-overlay.qcow2",
            memory_mib=args.memory_mib,
            smp=args.smp,
            tpm_sock=tpm_sock,
            seed_img=(args.scratch_dir / "seed.img") if args.verify_ssh else None,
            ssh_forward_port=2222 if args.verify_ssh else None,
        )
        print("DRY_RUN_OK")
        print(f"BOOT_MODE={effective_mode}")
        print("SWTPM_CMD=" + " ".join(swtpm_cmd))
        print("CMD=" + " ".join(cmd))
        return 0

    args.scratch_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="smoke-l1-", dir=args.scratch_dir
    ) as td:
        tmp = Path(td)
        vars_copy = tmp / "OVMF_VARS.fd"
        overlay = tmp / "l1-overlay.qcow2"
        tpm_dir = tmp / "tpm"
        tpm_dir.mkdir(parents=True, exist_ok=True)
        tpm_sock = tmp / "swtpm.sock"
        swtpm_log = tmp / "swtpm.log"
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

        seed_img: Path | None = None
        priv_key: Path | None = None
        ssh_port: int | None = None
        if args.verify_ssh:
            priv_key = tmp / "id_ed25519"
            pub_key = tmp / "id_ed25519.pub"
            subprocess.run(
                [
                    args.ssh_keygen_bin,
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "smoke-l1@localhost",
                    "-f",
                    str(priv_key),
                ],
                check=True,
            )
            priv_key.chmod(0o600)
            seed_img = tmp / "seed.img"
            create_seed_image(
                seed_img=seed_img,
                authorized_keys=pub_key,
                mkfs_vfat_bin=args.mkfs_vfat_bin,
                mcopy_bin=args.mcopy_bin,
            )
            ssh_port = pick_loopback_port()

        swtpm_cmd = build_swtpm_cmd(
            swtpm_bin=args.swtpm_bin,
            tpm_dir=tpm_dir,
            tpm_sock=tpm_sock,
            swtpm_log=swtpm_log,
        )
        swtpm_proc = subprocess.Popen(swtpm_cmd)
        proc: subprocess.Popen[str] | None = None
        try:
            for _ in range(50):
                if tpm_sock.exists():
                    break
                time.sleep(0.1)
            if not tpm_sock.exists():
                print("SMOKE_FAIL: swtpm socket did not appear", file=sys.stderr)
                return 1

            cmd = build_qemu_cmd(
                qemu_bin=args.qemu_bin,
                ovmf_code=args.ovmf_code,
                ovmf_vars_copy=vars_copy,
                overlay_qcow2=overlay,
                memory_mib=args.memory_mib,
                smp=args.smp,
                tpm_sock=tpm_sock,
                seed_img=seed_img,
                ssh_forward_port=ssh_port,
            )

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if effective_mode == "linux" else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
            )
            deadline = time.monotonic() + args.timeout_secs
            matched_line = None
            selected_linux = False
            captured_lines: list[str] = []
            assert proc.stdout is not None
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                    continue
                stripped = line.rstrip("\r\n")
                captured_lines.append(stripped)
                if len(captured_lines) > 400:
                    captured_lines.pop(200)

                if effective_mode == "elysia":
                    full_text = "\n".join(captured_lines)
                    if "ELYSIA_EXIT=" in stripped:
                        matched_line = stripped
                        break
                    if not verify_elysia_serial(full_text):
                        matched_line = stripped
                        break
                else:
                    if not selected_linux:
                        idx = parse_menu_entry_index(stripped, "NixOS Linux")
                        if idx is not None and proc.stdin is not None:
                            proc.stdin.write(f"{idx}")
                            proc.stdin.flush()
                            selected_linux = True
                    if READY_MARKER in stripped:
                        matched_line = stripped
                        break
                    if "ELYSIAN_L1_BOOT_OK " in stripped:
                        matched_line = stripped
                        break

            if effective_mode == "elysia":
                full_text = "\n".join(captured_lines)
                failures = verify_elysia_serial(full_text)
                if failures:
                    print("SMOKE_ELYSIA_FAIL:", file=sys.stderr)
                    for fail in failures:
                        print(f"  - {fail}", file=sys.stderr)
                    for ln in captured_lines[-40:]:
                        print(f"  {ln}", file=sys.stderr)
                    return 1
                print(f"SMOKE_PASS: elysia_default_boot marker={matched_line!r}")
                return 0

            if matched_line is None or READY_MARKER not in matched_line:
                print(f"SMOKE_FAIL: marker={matched_line!r}", file=sys.stderr)
                for ln in captured_lines[-40:]:
                    print(f"  {ln}", file=sys.stderr)
                return 1

            if args.verify_ssh:
                assert priv_key is not None and ssh_port is not None
                ok, detail = verify_ssh_kvm(
                    ssh_bin=args.ssh_bin,
                    priv_key=priv_key,
                    port=ssh_port,
                    timeout_secs=args.ssh_timeout_secs,
                )
                if not ok:
                    print(f"SMOKE_SSH_FAIL: {detail}", file=sys.stderr)
                    return 1
                print(f"SMOKE_PASS: {matched_line}")
                print(f"SSH_PASS: {detail}")
                return 0

            print(f"SMOKE_PASS: {matched_line}")
            return 0
        finally:
            terminate_proc(proc)
            terminate_proc(swtpm_proc)


def main(argv: list[str] | None = None) -> int:
    return run_smoke(parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
