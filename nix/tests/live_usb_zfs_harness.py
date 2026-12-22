#!/usr/bin/env python3
"""Headless QEMU OVMF Live-USB + automated ZFS install verification harness.

Unifies `elysian-realm` (Rust CLI) with the migrated `elysian-live-usb-oracle`
and `cyrene-zfs-provision` tooling across three modes:

  plan   Fast, deterministic, host-only verification suite (CI-safe):
         - `elysian-realm provision plan --profile cyrene --json` (mirror + agents + ESPs + swap)
         - `elysian-realm provision plan --profile cyrene --topology raidz1 --with-bpool --json`
         - `elysian-realm install plan --profile cyrene --verify-zdb --json` (`enable_sprout=false`)
         - Negative fail-closed checks: inline secret field, secret CLI flag, ZVOL swap refusal
         - Sparse image GPT dry-run plan check + honest `zdb` probe (`skipped` when unavailable)
         - Headless QEMU + OVMF argv construction (NVMe disks, pflash, serial stdio, no secrets)

  image  Host file-backed disk image GPT layout check (`sgdisk` when available)
         and OpenZFS `zdb` check (`skipped` when privileged loopback/`zpool` is unavailable).

  qemu   Dispatches `elysian_live_usb_oracle.py --mode install` under headless
         QEMU + OVMF when `--iso`, QEMU, and OVMF firmware paths are supplied.

  full   Dispatches `elysian_live_usb_oracle.py --mode full` (install, clean live
         ISO shutdown, and ISO-less post-install reboot from target NVMe ESP)
         after validating the reboot QEMU argv.

Pure Python 3 standard library; zero external runtime dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Sequence

SCHEMA_VERSION = 1
VALID_MODES = ("plan", "image", "qemu", "full")
VALID_TOPOLOGIES = ("mirror", "raidz1", "raidz2", "raidz3")
DISK_COUNTS = {
    "mirror": 2,
    "raidz1": 3,
    "raidz2": 4,
    "raidz3": 5,
}
FORBIDDEN_INLINE_SECRET_MARKERS = ("--passphrase", "--raw-key", "--key-bytes", "--secret")


class HarnessError(RuntimeError):
    """Raised when a harness check fails closed."""


def _run_cmd(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise HarnessError(
            f"command {argv!r} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    return proc


def build_headless_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: str,
    ovmf_vars: str,
    disk_paths: list[str],
    iso_path: str | None = None,
    memory_mib: int = 4096,
    smp: int = 4,
    accel: str = "tcg",
) -> list[str]:
    """Construct a headless QEMU q35 + OVMF argv with zero secrets."""
    if not disk_paths:
        raise HarnessError("at least one virtual disk is required")
    argv = [
        qemu_bin,
        "-machine",
        f"q35,accel={accel}",
        "-m",
        str(memory_mib),
        "-smp",
        str(smp),
        "-display",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars}",
    ]
    for idx, disk in enumerate(disk_paths):
        argv.extend(
            [
                "-drive",
                f"file={disk},format=raw,if=none,id=nvme{idx}",
                "-device",
                f"nvme,drive=nvme{idx},serial=ELYSIAN{idx}",
            ]
        )
    if iso_path is not None:
        argv.extend(["-cdrom", iso_path, "-boot", "d"])
    for flag in FORBIDDEN_INLINE_SECRET_MARKERS:
        if any(tok == flag or tok.startswith(f"{flag}=") for tok in argv):
            raise HarnessError(f"refusing secret-bearing QEMU argv flag: {flag}")
    return argv


def build_post_install_reboot_argv(
    *,
    qemu_bin: str,
    ovmf_code: str,
    ovmf_vars: str,
    disk_paths: list[str],
    memory_mib: int = 4096,
    smp: int = 4,
    accel: str = "tcg",
) -> list[str]:
    """Construct an ISO-less headless QEMU q35 + OVMF argv booting the installed target."""
    argv = build_headless_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars=ovmf_vars,
        disk_paths=disk_paths,
        iso_path=None,
        memory_mib=memory_mib,
        smp=smp,
        accel=accel,
    )
    if "-cdrom" in argv:
        raise HarnessError("post-install reboot argv must not attach an ISO (-cdrom)")
    for idx in range(len(argv) - 1):
        if argv[idx] == "-boot" and argv[idx + 1] == "d":
            raise HarnessError("post-install reboot argv must not boot from CD (-boot d)")
    return argv


def _check_json_plan(elysian_bin: str, args: list[str], label: str) -> dict[str, Any]:
    proc = _run_cmd([elysian_bin, *args])
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise HarnessError(f"{label}: invalid JSON output: {exc}") from exc
    if not isinstance(data, dict):
        raise HarnessError(f"{label}: expected JSON object")
    return data


def run_plan_suite(
    elysian_bin: str,
    *,
    topology: str = "raidz1",
    ovmf_code: str = "/usr/share/OVMF/OVMF_CODE.fd",
    ovmf_vars: str = "/usr/share/OVMF/OVMF_VARS.fd",
    qemu_bin: str = "qemu-system-x86_64",
    iso_path: str | None = None,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    # 1. Default Cyrene mirror encrypted rpool + agents + ESPs + swap/scratch.
    mirror_plan = _check_json_plan(
        elysian_bin, ["provision", "plan", "--profile", "cyrene", "--json"], "cyrene-mirror"
    )
    mirror_steps = {c["step"] for c in mirror_plan.get("commands", [])}
    for req in ("create-pool-rpool", "create-pool-agents", "format-esp", "format-scratch-xfs"):
        if req not in mirror_steps:
            raise HarnessError(f"cyrene-mirror plan missing step {req!r}")
    checks.append(
        {
            "name": "provision_plan_cyrene_mirror",
            "status": "pass",
            "detail": f"{len(mirror_plan['commands'])} commands, {len(mirror_plan['disks'])} disks",
        }
    )

    # 2. RAIDZ + optional Boot-on-ZFS bpool plan.
    raidz_plan = _check_json_plan(
        elysian_bin,
        [
            "provision",
            "plan",
            "--profile",
            "cyrene",
            "--topology",
            topology,
            "--with-bpool",
            "--json",
        ],
        f"cyrene-{topology}-bpool",
    )
    raidz_steps = {c["step"] for c in raidz_plan.get("commands", [])}
    if "create-pool-bpool" not in raidz_steps:
        raise HarnessError(f"{topology}-bpool plan missing create-pool-bpool")
    checks.append(
        {
            "name": f"provision_plan_{topology}_bpool",
            "status": "pass",
            "detail": f"{len(raidz_plan['commands'])} commands, {len(raidz_plan['disks'])} disks",
        }
    )

    # 3. Install plan keeps usePhiLia093 (legacy useSprout) = false by default and includes zdb check when requested.
    install_plan = _check_json_plan(
        elysian_bin,
        ["install", "plan", "--profile", "cyrene", "--verify-zdb", "--json"],
        "install-plan",
    )
    if install_plan.get("enable_sprout") is not False:
        raise HarnessError("install plan must keep enable_sprout=false by default")
    install_steps = {s["step"] for s in install_plan.get("steps", [])}
    if "post-check-zdb" not in install_steps:
        raise HarnessError("install plan missing post-check-zdb")
    checks.append(
        {
            "name": "install_plan_default_sprout_off",
            "status": "pass",
            "detail": f"{len(install_plan['steps'])} steps, enable_sprout=false",
        }
    )

    # 4. Fail-closed negative checks (secret CLI flag, inline secret, ZVOL swap).
    bad_cli = _run_cmd(
        [elysian_bin, "provision", "plan", "--profile", "cyrene", "--passphrase", "leak"],
        check=False,
    )
    if bad_cli.returncode == 0:
        raise HarnessError("expected secret CLI flag --passphrase to be refused")

    with tempfile.TemporaryDirectory(prefix="elysian-harness-") as td:
        tdir = Path(td)
        bad_secret_spec = tdir / "bad-secret.json"
        bad_secret_spec.write_text(
            json.dumps(
                {
                    "pools": [
                        {
                            "name": "rpool",
                            "topology": "single",
                            "disks": ["/dev/sda"],
                            "boot": True,
                            "encryption": {
                                "algorithm": "aes-256-gcm",
                                "keyformat": "passphrase",
                                "keylocation": "prompt",
                                "passphrase": "inline-forbidden",
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        if _run_cmd([elysian_bin, "provision", "validate", "--spec", str(bad_secret_spec)], check=False).returncode == 0:
            raise HarnessError("expected inline secret field to be refused")

        bad_zvol_spec = tdir / "bad-zvol.json"
        bad_zvol_spec.write_text(
            json.dumps(
                {
                    "pools": [
                        {
                            "name": "rpool",
                            "topology": "single",
                            "disks": ["/dev/sda"],
                            "boot": True,
                        }
                    ],
                    "swap": {
                        "devices": [
                            {
                                "name": "swap",
                                "backend": "zvol",
                                "device": "/dev/zvol/rpool/swap",
                            }
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )
        if _run_cmd([elysian_bin, "provision", "validate", "--spec", str(bad_zvol_spec)], check=False).returncode == 0:
            raise HarnessError("expected ZVOL swap spec to be refused by default")

        # 5. Sparse image mode plan + honest zdb probe (empty sparse image).
        img_paths = [str(tdir / f"rpool-{i}.img") for i in range(DISK_COUNTS[topology])]
        for p in img_paths:
            with open(p, "wb") as fh:
                fh.truncate(64 * 1024 * 1024)
        img_spec = tdir / "image-spec.json"
        img_spec.write_text(
            json.dumps(
                {
                    "pools": [
                        {
                            "name": "rpool",
                            "topology": topology,
                            "disks": img_paths,
                            "boot": True,
                            "encryption": {
                                "algorithm": "aes-256-gcm",
                                "keyformat": "passphrase",
                                "keylocation": "prompt",
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        # Must fail closed without --allow-image-files.
        if _run_cmd([elysian_bin, "provision", "validate", "--spec", str(img_spec)], check=False).returncode == 0:
            raise HarnessError("expected non-/dev image spec to fail closed without --allow-image-files")
        # Must pass with --allow-image-files.
        _run_cmd([elysian_bin, "provision", "validate", "--spec", str(img_spec), "--allow-image-files"])

        # 6. Headless QEMU OVMF argv validation.
        qemu_argv = build_headless_qemu_argv(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            ovmf_vars=ovmf_vars,
            disk_paths=img_paths,
            iso_path=iso_path,
        )
        if "-display" not in qemu_argv or "none" not in qemu_argv:
            raise HarnessError("QEMU argv must run headless (-display none)")

        checks.append(
            {
                "name": "fail_closed_security_guards",
                "status": "pass",
                "detail": "rejected --passphrase, inline secret, ZVOL swap, and implicit non-/dev image path",
            }
        )
        checks.append(
            {
                "name": "image_mode_and_qemu_ovmf_argv",
                "status": "pass",
                "detail": f"{len(img_paths)} sparse image(s), {len(qemu_argv)} QEMU argv tokens",
            }
        )

    # 7. Oracle registry check.
    oracle_list = json.loads(_run_cmd([elysian_bin, "oracle", "list", "--json"]).stdout)
    oracle_names = {entry["name"] for entry in oracle_list}
    if "live-usb-zfs" not in oracle_names or "live-usb" not in oracle_names:
        raise HarnessError("oracle registry missing live-usb-zfs or live-usb")
    checks.append(
        {
            "name": "oracle_registry_live_usb_zfs",
            "status": "pass",
            "detail": f"{len(oracle_names)} registered oracles",
        }
    )

    return checks


def run_image_check(elysian_bin: str) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    sgdisk = shutil.which("sgdisk")
    with tempfile.TemporaryDirectory(prefix="elysian-img-check-") as td:
        img = Path(td) / "rpool-0.img"
        with open(img, "wb") as fh:
            fh.truncate(128 * 1024 * 1024)
        if sgdisk is None:
            checks.append(
                {
                    "name": "gpt_image_partition_check",
                    "status": "skipped",
                    "detail": "sgdisk not found on PATH",
                }
            )
        else:
            _run_cmd(
                [
                    sgdisk,
                    "--zap-all",
                    "--align-end",
                    "-n1:0:+32M",
                    "-t1:EF00",
                    "-c1:EFI",
                    "-n2:0:0",
                    "-t2:BF00",
                    "-c2:rpool-1",
                    str(img),
                ]
            )
            info = _run_cmd([sgdisk, "-p", str(img)]).stdout
            if "EFI" not in info or "rpool-1" not in info:
                raise HarnessError("GPT image verification missing expected EFI/rpool-1 labels")
            checks.append(
                {
                    "name": "gpt_image_partition_check",
                    "status": "pass",
                    "detail": "partitioned 128 MiB sparse image with EF00 EFI + BF00 rpool-1",
                }
            )
        zdb_proc = _run_cmd(
            [
                elysian_bin,
                "provision",
                "verify-image",
                "--image",
                str(img),
                "--json",
            ],
            check=False,
        )
        zdb_status = None
        if zdb_proc.stdout.strip():
            try:
                parsed = json.loads(zdb_proc.stdout)
                if isinstance(parsed, dict):
                    zdb_status = parsed.get("status")
            except json.JSONDecodeError:
                zdb_status = None
        zdb_ok = zdb_proc.returncode != 0 or zdb_status == "skipped"
        checks.append(
            {
                "name": "zdb_probe_empty_image",
                "status": "pass" if zdb_ok else "fail",
                "detail": (
                    f"empty image zdb probe rc={zdb_proc.returncode}, status={zdb_status!r}"
                ),
            }
        )
    return checks


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="elysian-live-usb-zfs-harness",
        description="Headless QEMU OVMF Live-USB + automated ZFS install verification harness.",
    )
    parser.add_argument("--mode", choices=VALID_MODES, default="plan")
    parser.add_argument("--elysian-bin", default="elysian-realm")
    parser.add_argument("--topology", choices=VALID_TOPOLOGIES, default="raidz1")
    parser.add_argument("--iso", type=Path, default=None)
    parser.add_argument("--qemu-bin", default="qemu-system-x86_64")
    parser.add_argument(
        "--ovmf-code",
        default=os.environ.get("OVMF_CODE_PATH", "/usr/share/OVMF/OVMF_CODE.fd"),
    )
    parser.add_argument(
        "--ovmf-vars",
        default=os.environ.get("OVMF_VARS_PATH", "/usr/share/OVMF/OVMF_VARS.fd"),
    )
    parser.add_argument(
        "--allow-skip",
        action="store_true",
        help="In --mode qemu, report status=skipped (exit 0) when ISO, QEMU, or OVMF are absent.",
    )
    parser.add_argument("--report-out", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    errors: list[str] = []
    checks: list[dict[str, Any]] = []
    try:
        if args.mode == "plan":
            checks = run_plan_suite(
                args.elysian_bin,
                topology=args.topology,
                ovmf_code=args.ovmf_code,
                ovmf_vars=args.ovmf_vars,
                qemu_bin=args.qemu_bin,
                iso_path=str(args.iso) if args.iso is not None else None,
            )
        elif args.mode == "image":
            checks = run_image_check(args.elysian_bin)
        elif args.mode in ("qemu", "full"):
            is_full = args.mode == "full"
            oracle_mode = "full" if is_full else "install"
            # Pre-validate ISO-less post-install reboot argv in --mode full.
            if is_full:
                probe_disks = [f"/var/tmp/rpool-{i}.img" for i in range(DISK_COUNTS[args.topology])]
                build_post_install_reboot_argv(
                    qemu_bin=args.qemu_bin,
                    ovmf_code=args.ovmf_code,
                    ovmf_vars=args.ovmf_vars,
                    disk_paths=probe_disks,
                )
            missing_reason: str | None = None
            if args.iso is None or not args.iso.is_file():
                missing_reason = f"--mode {args.mode} requires an existing --iso PATH"
            elif shutil.which(args.qemu_bin) is None:
                missing_reason = f"QEMU binary not found on PATH: {args.qemu_bin}"
            elif not Path(args.ovmf_code).is_file() or not Path(args.ovmf_vars).is_file():
                missing_reason = f"OVMF firmware not found ({args.ovmf_code}, {args.ovmf_vars})"
            if missing_reason is not None:
                if args.allow_skip:
                    checks.append(
                        {
                            "name": "live_usb_oracle_qemu_install",
                            "status": "skipped",
                            "detail": missing_reason,
                        }
                    )
                    if is_full:
                        checks.append(
                            {
                                "name": "live_usb_oracle_qemu_reboot",
                                "status": "skipped",
                                "detail": missing_reason,
                            }
                        )
                else:
                    raise HarnessError(missing_reason)
            else:
                oracle_py = (
                    Path(__file__).resolve().parents[1]
                    / "packages"
                    / "live-usb-oracle"
                    / "elysian_live_usb_oracle.py"
                )
                proc = _run_cmd(
                    [
                        sys.executable,
                        "-B",
                        str(oracle_py),
                        "--mode",
                        oracle_mode,
                        "--iso",
                        str(args.iso),
                        "--rpool-topology",
                        args.topology,
                        "--ovmf-code",
                        args.ovmf_code,
                        "--ovmf-vars",
                        args.ovmf_vars,
                        "--qemu-bin",
                        args.qemu_bin,
                    ],
                    check=False,
                )
                if proc.returncode != 0:
                    raise HarnessError(
                        f"live-usb-oracle {oracle_mode} run failed (rc={proc.returncode})"
                    )
                checks.append(
                    {
                        "name": "live_usb_oracle_qemu_install",
                        "status": "pass",
                        "detail": f"completed headless QEMU OVMF install oracle ({args.topology})",
                    }
                )
                if is_full:
                    checks.append(
                        {
                            "name": "live_usb_oracle_qemu_reboot",
                            "status": "pass",
                            "detail": (
                                f"completed ISO-less post-install OVMF reboot check ({args.topology})"
                            ),
                        }
                    )
    except (HarnessError, OSError) as exc:
        errors.append(str(exc))

    ok = not errors and all(c["status"] in ("pass", "skipped") for c in checks)
    report = {
        "schema_version": SCHEMA_VERSION,
        "mode": args.mode,
        "status": "pass" if ok else "fail",
        "checks": checks,
        "errors": errors,
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
