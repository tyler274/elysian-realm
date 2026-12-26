#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Headless OVMF + swtpm -> PhiLia093 -> Elysia L1 boot smoke helper (DAB-1631)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_smoke(
    philia_efi: pathlib.Path,
    elysia_efi: pathlib.Path,
    ovmf_code: pathlib.Path,
    ovmf_vars: pathlib.Path,
    timeout_secs: int,
    work_root: pathlib.Path,
) -> dict:
    work_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="w93a-philia-", dir=str(work_root)) as td:
        work = pathlib.Path(td)
        esp = work / "esp"
        boot_dir = esp / "EFI" / "BOOT"
        philia_dir = esp / "EFI" / "philia093"
        elysia_dir = esp / "EFI" / "elysia"
        swtpm_dir = work / "swtpm"
        tmp_dir = work / "tmp"
        for d in (boot_dir, philia_dir, elysia_dir, swtpm_dir, tmp_dir):
            d.mkdir(parents=True, exist_ok=True)

        shutil.copyfile(philia_efi, boot_dir / "BOOTX64.EFI")
        shutil.copyfile(philia_efi, philia_dir / "philia093-x86_64.efi")
        shutil.copyfile(elysia_efi, elysia_dir / "elysia-x86_64.efi")
        (philia_dir / "philia093.toml").write_text(
            "\n".join(
                [
                    "version = 1",
                    "",
                    "[options]",
                    'menu-style = "basic"',
                    "menu-timeout = 1",
                    'default-entry = "elysia"',
                    "",
                    "[actions.boot-elysia.chainload]",
                    'path = "\\\\EFI\\\\elysia\\\\elysia-x86_64.efi"',
                    'options = ["elysia.uefi=philia093-l1"]',
                    "",
                    "[entries.elysia]",
                    'title = "Elysia (Default)"',
                    'sort-key = "00-elysia"',
                    'actions = ["boot-elysia"]',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        ovmf_vars_rw = work / "OVMF_VARS_rw.fd"
        shutil.copyfile(ovmf_vars, ovmf_vars_rw)
        os.chmod(ovmf_vars_rw, 0o644)

        serial_log = work / "serial.log"
        swtpm_sock = swtpm_dir / "swtpm-sock"
        env = dict(os.environ)
        env["TMPDIR"] = str(tmp_dir)

        swtpm_proc = subprocess.Popen(
            [
                "swtpm",
                "socket",
                "--tpm2",
                "--tpmstate",
                f"dir={swtpm_dir}",
                "--ctrl",
                f"type=unixio,path={swtpm_sock}",
                "--log",
                "level=0",
            ],
            env=env,
        )
        try:
            for _ in range(40):
                if swtpm_sock.exists():
                    break
                time.sleep(0.05)

            t0 = time.monotonic()
            timed_out = False
            try:
                proc = subprocess.run(
                    [
                        "qemu-system-x86_64",
                        "-machine",
                        "q35,accel=kvm",
                        "-cpu",
                        "host",
                        "-smp",
                        "2",
                        "-m",
                        "1024M",
                        "-display",
                        "none",
                        "-no-reboot",
                        "-serial",
                        f"file:{serial_log}",
                        "-monitor",
                        "none",
                        "-chardev",
                        f"socket,id=chrtpm,path={swtpm_sock}",
                        "-tpmdev",
                        "emulator,id=tpm0,chardev=chrtpm",
                        "-device",
                        "tpm-tis,tpmdev=tpm0",
                        "-drive",
                        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                        "-drive",
                        f"if=pflash,format=raw,file={ovmf_vars_rw}",
                        "-drive",
                        f"format=raw,file=fat:ro:{esp},snapshot=on",
                        "-device",
                        "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    ],
                    env=env,
                    timeout=timeout_secs,
                    capture_output=True,
                    text=True,
                )
                qemu_rc = proc.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
                qemu_rc = 124
            elapsed = round(time.monotonic() - t0, 4)
        finally:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()

        raw = serial_log.read_bytes() if serial_log.exists() else b""
        txt = raw.decode("utf-8", errors="replace").replace("\r", "")
        txt = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", txt)
        lines = [line for line in txt.splitlines() if line.strip()]

        philia_seen = any("philia" in ln.lower() for ln in lines)
        elysia_seen = any("elysia" in ln.lower() for ln in lines)
        exit_seen = any("ELYSIA_EXIT=0" in ln for ln in lines)
        svm_seen = any("Zen5/AMD SVM online on /dev/kvm" in ln for ln in lines)

        return {
            "schema": "elysian-l1-elysia-root-smoke/v1",
            "ticket": "DAB-1631",
            "milestone": "M34",
            "track": "93A",
            "boot_chain": "OVMF+swtpm->PhiLia093->Elysia",
            "philia_efi_sha256": sha256_file(philia_efi),
            "elysia_efi_sha256": sha256_file(elysia_efi),
            "qemu_rc": qemu_rc,
            "timed_out": timed_out,
            "elapsed_secs": elapsed,
            "serial_bytes": len(raw),
            "serial_lines": len(lines),
            "philia_banner_seen": philia_seen,
            "elysia_banner_seen": elysia_seen,
            "svm_banner_seen": svm_seen,
            "elysia_exit_zero": exit_seen,
            "status": (
                "pass"
                if (philia_seen and elysia_seen and exit_seen and svm_seen and not timed_out and qemu_rc == 0)
                else "partial"
            ),
            "sample_banners": [
                ln[:160]
                for ln in lines
                if any(
                    k in ln
                    for k in (
                        "PhiLia",
                        "philia",
                        "ExitBootServices OK",
                        "Zen5/AMD SVM",
                        "SMEP=on",
                        "SMP + APIC verification PASSED",
                        "ElyMalloc SMP stress PASSED",
                        "ALL TESTS PASSED",
                        "ELYSIA_EXIT=0",
                    )
                )
            ][:16],
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--philia-efi", type=pathlib.Path, required=True)
    ap.add_argument("--elysia-efi", type=pathlib.Path, required=True)
    ap.add_argument("--ovmf-code", type=pathlib.Path, required=True)
    ap.add_argument("--ovmf-vars", type=pathlib.Path, required=True)
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument(
        "--work-root",
        type=pathlib.Path,
        default=pathlib.Path("/agents/elysian/host/tmp"),
    )
    ap.add_argument("--out", type=pathlib.Path, required=True)
    args = ap.parse_args()
    report = run_smoke(
        args.philia_efi,
        args.elysia_efi,
        args.ovmf_code,
        args.ovmf_vars,
        args.timeout,
        args.work_root,
    )
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
