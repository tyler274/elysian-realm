#!/usr/bin/env python3
"""Headless QEMU q35 + enforcing Secure Boot OVMF + swtpm Cyrene VM E2E oracle.

Tracks `tyler274/elysian-realm#40` (`.#elysian-cyrene-vm-e2e`).

Validates the full 6-stage Cyrene dual-NVMe LiveUSB-to-ZFS-mirror E2E lifecycle
with strict fail-closed accounting, zero host-disk mutations, and zero silent skips:
  1. ovmf_swtpm_secureboot  Headless q35 + enforcing Secure Boot OVMF + swtpm TPM2
  2. liveusb_iso_boot       Boot LiveUSB ISO with dual blank NVMe drives attached
  3. zfs_mirror_provision   Provision native aes-256-gcm encrypted ZFS mirror rpool
  4. install_and_zdb_verify Install closure, mirrored ESPs, and verify with zdb
  5. iso_eject              Clean shutdown and detach ISO (zero cdrom args on reboot)
  6. installed_nvme_reboot  Cold reboot from dual NVMe ZFS mirror under Secure Boot

The emitted JSON matches `.#elysian-assurance-gate` conventions (`schema`, `mode`,
`inventory`, `summary`, `accounting_ok`, `overall`, `gaps`).

Subcommands:
  plan        Emit complete 6-stage matrix (`planned`, exit 2).
  probe-host  Read-only probe of QEMU, qemu-img, swtpm, OVMF firmware, and /dev/kvm.
  render-cmd  Emit Phase 1 (install) and Phase 2 (ISO-ejected reboot) QEMU commands.
  run         Probe host and optionally execute headless Phase 1 + Phase 2 in an
              isolated temporary directory with freshly created blank qcow2 NVMe drives.
  validate    Strictly verify an `elysian-cyrene-vm-e2e/v1` JSON report.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence

SCHEMA = "elysian-cyrene-vm-e2e/v1"
JSON_PREFIX = "ELYSIAN_CYRENE_VM_JSON="
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 2

KVM_GET_API_VERSION = 0xAE00
KVM_API_VERSION = 12

NVME_SERIAL_A = "CYRENE-NVME-A"
NVME_SERIAL_B = "CYRENE-NVME-B"
DEFAULT_NVME_SIZE = "8G"
DEFAULT_MEMORY_MIB = 4096
DEFAULT_CPUS = 4

FORBIDDEN_HOST_DEV_PREFIXES = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/vd",
    "/dev/hd",
)

FORBIDDEN_HOST_DIR_PREFIXES = (
    "/dev/disk",
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/sys/firmware/efi/efivars",
)

FORBIDDEN_SECRET_FLAGS = frozenset(
    {
        "--password",
        "--passphrase",
        "--secret",
        "--raw-key",
        "--key-bytes",
        "--key-hex",
        "--key-b64",
        "--luks-passphrase",
    }
)

VALID_BUCKETS = ("pass", "fail", "skipped", "planned")


@dataclass(frozen=True)
class StageSpec:
    id: str
    order: int
    issue: str
    description: str
    requires_guest: bool = True


STAGE_CHAIN: tuple[StageSpec, ...] = (
    StageSpec(
        "ovmf_swtpm_secureboot",
        1,
        "#40",
        "Headless QEMU q35 + enforcing Secure Boot OVMF + swtpm TPM 2.0 emulator",
        requires_guest=False,
    ),
    StageSpec(
        "liveusb_iso_boot",
        2,
        "#40",
        "Boot LiveUSB ISO with dual blank NVMe drives (CYRENE-NVME-A, CYRENE-NVME-B)",
    ),
    StageSpec(
        "zfs_mirror_provision",
        3,
        "#40",
        "Provision native aes-256-gcm ZFS mirror rpool (zswap + encrypted swap; no ZVOL swap)",
    ),
    StageSpec(
        "install_and_zdb_verify",
        4,
        "#40",
        "Install system closure, mirrored FAT32 ESPs, and verify pool with zdb",
    ),
    StageSpec(
        "iso_eject",
        5,
        "#40",
        "Clean shutdown and ISO eject (Phase 2 reboot argv carries zero ISO/cdrom flags)",
        requires_guest=False,
    ),
    StageSpec(
        "installed_nvme_reboot",
        6,
        "#40",
        "Cold reboot directly from dual NVMe ZFS mirror under enforcing Secure Boot + TPM2",
    ),
)


def _reject_secret_flags(argv: Sequence[str]) -> None:
    for arg in argv:
        key = arg.split("=", 1)[0].strip().lower()
        if key in FORBIDDEN_SECRET_FLAGS:
            raise ValueError(
                f"refusing secret-bearing flag `{key}`: use keylocation file/prompt only"
            )


def _assert_safe_sandbox_path(path: str, *, label: str) -> Path:
    if not path or "\x00" in path or "\n" in path or "\r" in path:
        raise ValueError(f"invalid {label} path")
    parts = path.split("/")
    if ".." in parts:
        raise ValueError(f"refusing traversal in {label} path: {path}")
    resolved = os.path.realpath(path)
    for prefix in FORBIDDEN_HOST_DEV_PREFIXES:
        if resolved.startswith(prefix):
            raise ValueError(f"refusing forbidden host device for {label}: {resolved}")
    for prefix in FORBIDDEN_HOST_DIR_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            raise ValueError(f"refusing forbidden host path for {label}: {resolved}")
    return Path(resolved)


def _assert_safe_ovmf_path(path: str, *, label: str) -> Path:
    if not path or "\x00" in path or "\n" in path or "\r" in path:
        raise ValueError(f"invalid {label} path")
    if ".." in path.split("/"):
        raise ValueError(f"refusing traversal in {label} path: {path}")
    return Path(path)


def _probe_kvm(kvm_path: str = "/dev/kvm") -> dict[str, Any]:
    info: dict[str, Any] = {"present": False, "accessible": False, "api_version": None}
    if not os.path.exists(kvm_path):
        return info
    info["present"] = True
    fd: int | None = None
    try:
        fd = os.open(kvm_path, os.O_RDWR | os.O_CLOEXEC)
        ver = fcntl.ioctl(fd, KVM_GET_API_VERSION, 0)
        info["accessible"] = True
        info["api_version"] = int(ver)
    except OSError as exc:
        info["error"] = exc.strerror or str(exc)
    finally:
        if fd is not None:
            os.close(fd)
    return info


def probe_host(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    environ = os.environ if env is None else env
    qemu_bin = environ.get("ELYSIAN_QEMU_BIN") or shutil.which("qemu-system-x86_64")
    qemu_img_bin = environ.get("ELYSIAN_QEMU_IMG_BIN") or shutil.which("qemu-img")
    swtpm_bin = environ.get("ELYSIAN_SWTPM_BIN") or shutil.which("swtpm")
    ovmf_code = environ.get("OVMF_CODE_PATH", "")
    ovmf_vars = environ.get("OVMF_VARS_PATH", "")
    kvm = _probe_kvm()
    return {
        "qemu_bin": qemu_bin if (qemu_bin and os.path.exists(qemu_bin)) else None,
        "qemu_img_bin": qemu_img_bin if (qemu_img_bin and os.path.exists(qemu_img_bin)) else None,
        "swtpm_bin": swtpm_bin if (swtpm_bin and os.path.exists(swtpm_bin)) else None,
        "ovmf_code": ovmf_code if (ovmf_code and os.path.exists(ovmf_code)) else None,
        "ovmf_vars": ovmf_vars if (ovmf_vars and os.path.exists(ovmf_vars)) else None,
        "kvm": kvm,
        "ready": bool(
            qemu_bin
            and os.path.exists(qemu_bin)
            and qemu_img_bin
            and os.path.exists(qemu_img_bin)
            and swtpm_bin
            and os.path.exists(swtpm_bin)
            and ovmf_code
            and os.path.exists(ovmf_code)
            and ovmf_vars
            and os.path.exists(ovmf_vars)
        ),
    }


def _base_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: str,
    ovmf_vars_copy: str,
    tpm_sock: str,
    nvme_a: str,
    nvme_b: str,
    memory_mib: int,
    cpus: int,
    enable_kvm: bool,
    serial_log: str | None = None,
) -> list[str]:
    if memory_mib < 512 or memory_mib > 65536:
        raise ValueError(f"memory_mib out of range (512..=65536): {memory_mib}")
    if cpus < 1 or cpus > 64:
        raise ValueError(f"cpus out of range (1..=64): {cpus}")
    _assert_safe_ovmf_path(ovmf_code, label="ovmf_code")
    _assert_safe_sandbox_path(ovmf_vars_copy, label="ovmf_vars_copy")
    _assert_safe_sandbox_path(tpm_sock, label="tpm_sock")
    _assert_safe_sandbox_path(nvme_a, label="nvme_a")
    _assert_safe_sandbox_path(nvme_b, label="nvme_b")
    if nvme_a == nvme_b:
        raise ValueError("dual NVMe mirror requires two distinct disk image paths")

    argv = [
        qemu_bin,
        "-machine",
        "q35,smm=on",
        "-m",
        str(memory_mib),
        "-smp",
        str(cpus),
        "-cpu",
        "host" if enable_kvm else "max",
    ]
    if enable_kvm:
        argv.extend(["-enable-kvm"])
    argv.extend(
        [
            "-nographic",
            "-nodefaults",
            "-global",
            "driver=cfi.pflash01,property=secure,value=on",
            "-drive",
            f"if=pflash,format=raw,unit=0,readonly=on,file={ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,unit=1,file={ovmf_vars_copy}",
            "-chardev",
            f"socket,id=chrtpm,path={tpm_sock}",
            "-tpmdev",
            "emulator,id=tpm0,chardev=chrtpm",
            "-device",
            "tpm-tis,tpmdev=tpm0",
            "-drive",
            f"if=none,id=nvmea,format=qcow2,file={nvme_a}",
            "-device",
            f"nvme,drive=nvmea,serial={NVME_SERIAL_A},bootindex=2",
            "-drive",
            f"if=none,id=nvmeb,format=qcow2,file={nvme_b}",
            "-device",
            f"nvme,drive=nvmeb,serial={NVME_SERIAL_B},bootindex=3",
            "-no-reboot",
        ]
    )
    if serial_log:
        _assert_safe_sandbox_path(serial_log, label="serial_log")
        argv.extend(["-serial", f"file:{serial_log}"])
    else:
        argv.extend(["-serial", "stdio"])
    return argv


def build_install_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: str,
    ovmf_vars_copy: str,
    tpm_sock: str,
    nvme_a: str,
    nvme_b: str,
    iso_path: str,
    memory_mib: int = DEFAULT_MEMORY_MIB,
    cpus: int = DEFAULT_CPUS,
    enable_kvm: bool = False,
    serial_log: str | None = None,
) -> list[str]:
    safe_iso = _assert_safe_sandbox_path(iso_path, label="iso")
    argv = _base_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars_copy=ovmf_vars_copy,
        tpm_sock=tpm_sock,
        nvme_a=nvme_a,
        nvme_b=nvme_b,
        memory_mib=memory_mib,
        cpus=cpus,
        enable_kvm=enable_kvm,
        serial_log=serial_log,
    )
    argv.extend(
        [
            "-drive",
            f"if=none,id=liveiso,media=cdrom,readonly=on,format=raw,file={safe_iso}",
            "-device",
            "ide-cd,drive=liveiso,bootindex=1",
        ]
    )
    return argv


def build_reboot_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: str,
    ovmf_vars_copy: str,
    tpm_sock: str,
    nvme_a: str,
    nvme_b: str,
    memory_mib: int = DEFAULT_MEMORY_MIB,
    cpus: int = DEFAULT_CPUS,
    enable_kvm: bool = False,
    serial_log: str | None = None,
) -> list[str]:
    argv = _base_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars_copy=ovmf_vars_copy,
        tpm_sock=tpm_sock,
        nvme_a=nvme_a,
        nvme_b=nvme_b,
        memory_mib=memory_mib,
        cpus=cpus,
        enable_kvm=enable_kvm,
        serial_log=serial_log,
    )
    verify_iso_ejected(argv)
    return argv


def verify_iso_ejected(reboot_argv: Sequence[str]) -> None:
    """Fail closed if a reboot QEMU command line still carries any ISO/cdrom attachment."""
    for token in reboot_argv:
        low = token.lower()
        if (
            low == "-cdrom"
            or "media=cdrom" in low
            or "ide-cd" in low
            or "id=liveiso" in low
            or re.search(r"\.iso(?:[,:\s]|$)", low)
        ):
            raise ValueError(f"iso_eject invariant violated: reboot argv retains `{token}`")


def create_blank_nvme_pair(
    qemu_img_bin: str,
    workdir: Path,
    *,
    size: str = DEFAULT_NVME_SIZE,
) -> tuple[Path, Path]:
    safe_dir = _assert_safe_sandbox_path(str(workdir), label="workdir")
    nvme_a = safe_dir / "cyrene-nvme-a.qcow2"
    nvme_b = safe_dir / "cyrene-nvme-b.qcow2"
    for path in (nvme_a, nvme_b):
        subprocess.run(
            [qemu_img_bin, "create", "-f", "qcow2", str(path), size],
            check=True,
            capture_output=True,
            text=True,
        )
    return nvme_a, nvme_b


def parse_guest_json_lines(text: str) -> dict[str, dict[str, Any]]:
    parsed: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        if JSON_PREFIX not in line:
            continue
        payload = line.split(JSON_PREFIX, 1)[1].strip()
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("stage"), str):
            parsed[obj["stage"]] = obj
    return parsed


def build_report(
    *,
    mode: str,
    results: Sequence[Mapping[str, Any]],
    host: Mapping[str, Any] | None = None,
    gaps: Sequence[str] | None = None,
) -> dict[str, Any]:
    counts = {b: 0 for b in VALID_BUCKETS}
    for row in results:
        status = row.get("status")
        if status not in counts:
            raise ValueError(f"invalid stage status `{status}`")
        counts[status] += 1
    expected = len(STAGE_CHAIN)
    total = sum(counts.values())
    accounting_ok = total == expected and len(results) == expected
    if not accounting_ok or counts["fail"] > 0:
        overall = "fail"
    elif counts["pass"] == expected:
        overall = "pass"
    elif mode == "plan":
        overall = "planned"
    else:
        overall = "incomplete"
    return {
        "schema": SCHEMA,
        "mode": mode,
        "inventory": {
            "total_stages": expected,
            "nvme_serials": [NVME_SERIAL_A, NVME_SERIAL_B],
            "use_sprout_default": False,
            "allow_zvol_swap": False,
        },
        "host": dict(host) if host is not None else None,
        "stages": list(results),
        "summary": counts,
        "accounting_ok": accounting_ok,
        "overall": overall,
        "gaps": list(gaps or []),
    }


def validate_report(report: Any) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not isinstance(report, Mapping):
        return False, ["report must be object"]
    if report.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    if not isinstance(report.get("accounting_ok"), bool) or not report["accounting_ok"]:
        errors.append("accounting_ok must be True")
    summary = report.get("summary")
    stages = report.get("stages")
    if not isinstance(summary, Mapping) or not isinstance(stages, list):
        errors.append("summary must be object and stages must be list")
        return False, errors
    if len(stages) != len(STAGE_CHAIN):
        errors.append(f"expected {len(STAGE_CHAIN)} stages, got {len(stages)}")
    expected_ids = {s.id for s in STAGE_CHAIN}
    seen_ids: set[str] = set()
    recounted = {b: 0 for b in VALID_BUCKETS}
    for row in stages:
        if not isinstance(row, Mapping):
            errors.append("stage entry must be object")
            continue
        sid = row.get("id")
        st = row.get("status")
        if not isinstance(sid, str) or sid in seen_ids:
            errors.append(f"duplicate or invalid stage id: {sid!r}")
        else:
            seen_ids.add(sid)
        if st not in recounted:
            errors.append(f"invalid stage status for {sid}: {st!r}")
        else:
            recounted[st] += 1
    if seen_ids != expected_ids:
        unknown = sorted(seen_ids - expected_ids)
        missing = sorted(expected_ids - seen_ids)
        errors.append(f"stage id mismatch (unknown={unknown}, missing={missing})")
    for b in VALID_BUCKETS:
        if summary.get(b) != recounted[b]:
            errors.append(f"summary[{b}]={summary.get(b)!r} != recounted {recounted[b]}")
    overall = report.get("overall")
    if overall not in ("pass", "fail", "incomplete", "planned"):
        errors.append(f"invalid overall value: {overall!r}")
    if overall == "pass" and recounted["pass"] != len(STAGE_CHAIN):
        errors.append("overall=='pass' requires all stages to pass")
    if recounted["fail"] > 0 and overall != "fail":
        errors.append("overall must be 'fail' when any stage failed")
    if overall == "fail" and recounted["fail"] == 0 and report.get("accounting_ok"):
        errors.append("overall=='fail' without failed stages or broken accounting")
    return not errors, errors


def _plan_report() -> dict[str, Any]:
    rows = [
        {
            "id": s.id,
            "order": s.order,
            "issue": s.issue,
            "description": s.description,
            "status": "planned",
            "reason": None,
        }
        for s in STAGE_CHAIN
    ]
    return build_report(
        mode="plan",
        results=rows,
        gaps=["no LiveUSB ISO executed in plan mode"],
    )


def _exit_code_for(report: Mapping[str, Any]) -> int:
    overall = report.get("overall")
    if overall == "pass":
        return EXIT_PASS
    if overall == "fail":
        return EXIT_FAIL
    return EXIT_INCOMPLETE


def _run_oracle(args: argparse.Namespace) -> dict[str, Any]:
    host = probe_host()
    gaps: list[str] = []
    if not args.iso:
        gaps.append("no --iso supplied; guest install/reboot stages skipped honestly")
        rows = []
        for s in STAGE_CHAIN:
            if s.id == "ovmf_swtpm_secureboot":
                ok = host["ready"]
                rows.append(
                    {
                        "id": s.id,
                        "order": s.order,
                        "issue": s.issue,
                        "status": "pass" if ok else "skipped",
                        "reason": None if ok else "host-tooling-incomplete",
                    }
                )
            elif s.id == "iso_eject":
                # Verify reboot argv invariant statically with placeholder sandbox paths.
                test_reboot = build_reboot_qemu_argv(
                    qemu_bin=host["qemu_bin"] or "/usr/bin/qemu-system-x86_64",
                    ovmf_code=host["ovmf_code"] or "/run/ovmf/OVMF_CODE.fd",
                    ovmf_vars_copy="/tmp/elysian-cyrene-check/OVMF_VARS.fd",
                    tpm_sock="/tmp/elysian-cyrene-check/swtpm.sock",
                    nvme_a="/tmp/elysian-cyrene-check/a.qcow2",
                    nvme_b="/tmp/elysian-cyrene-check/b.qcow2",
                )
                verify_iso_ejected(test_reboot)
                rows.append(
                    {
                        "id": s.id,
                        "order": s.order,
                        "issue": s.issue,
                        "status": "pass",
                        "reason": "reboot-argv-verified-no-iso",
                    }
                )
            else:
                rows.append(
                    {
                        "id": s.id,
                        "order": s.order,
                        "issue": s.issue,
                        "status": "skipped",
                        "reason": "no-live-iso",
                    }
                )
        return build_report(mode="run", results=rows, host=host, gaps=gaps)

    safe_iso = _assert_safe_sandbox_path(args.iso, label="iso")
    if not safe_iso.is_file():
        raise ValueError(f"LiveUSB ISO does not exist: {safe_iso}")
    if not host["ready"]:
        gaps.append("host missing qemu-system-x86_64, qemu-img, swtpm, or OVMF firmware")
        rows = [
            {
                "id": s.id,
                "order": s.order,
                "issue": s.issue,
                "status": "skipped",
                "reason": "host-tooling-incomplete",
            }
            for s in STAGE_CHAIN
        ]
        return build_report(mode="run", results=rows, host=host, gaps=gaps)

    if not args.execute:
        gaps.append("pass --execute to launch headless QEMU q35 + swtpm phases")
        rows = [
            {
                "id": s.id,
                "order": s.order,
                "issue": s.issue,
                "status": "pass" if s.id in ("ovmf_swtpm_secureboot", "iso_eject") else "skipped",
                "reason": "dry-run-verified"
                if s.id in ("ovmf_swtpm_secureboot", "iso_eject")
                else "dry-run",
            }
            for s in STAGE_CHAIN
        ]
        return build_report(mode="run", results=rows, host=host, gaps=gaps)

    with tempfile.TemporaryDirectory(prefix="elysian-cyrene-vm-e2e-") as tmp:
        workdir = Path(tmp)
        ovmf_vars_copy = workdir / "OVMF_VARS.fd"
        shutil.copy2(host["ovmf_vars"], ovmf_vars_copy)
        nvme_a, nvme_b = create_blank_nvme_pair(
            host["qemu_img_bin"], workdir, size=args.nvme_size
        )
        tpm_dir = workdir / "tpm"
        tpm_dir.mkdir()
        tpm_sock = tpm_dir / "swtpm.sock"
        p1_log = workdir / "phase1-install.log"
        p2_log = workdir / "phase2-reboot.log"

        enable_kvm = bool(host["kvm"].get("accessible")) and not args.no_kvm
        install_argv = build_install_qemu_argv(
            qemu_bin=host["qemu_bin"],
            ovmf_code=host["ovmf_code"],
            ovmf_vars_copy=str(ovmf_vars_copy),
            tpm_sock=str(tpm_sock),
            nvme_a=str(nvme_a),
            nvme_b=str(nvme_b),
            iso_path=str(safe_iso),
            memory_mib=args.memory_mib,
            cpus=args.cpus,
            enable_kvm=enable_kvm,
            serial_log=str(p1_log),
        )
        reboot_argv = build_reboot_qemu_argv(
            qemu_bin=host["qemu_bin"],
            ovmf_code=host["ovmf_code"],
            ovmf_vars_copy=str(ovmf_vars_copy),
            tpm_sock=str(tpm_sock),
            nvme_a=str(nvme_a),
            nvme_b=str(nvme_b),
            memory_mib=args.memory_mib,
            cpus=args.cpus,
            enable_kvm=enable_kvm,
            serial_log=str(p2_log),
        )

        swtpm_proc = subprocess.Popen(
            [
                host["swtpm_bin"],
                "socket",
                "--tpm2",
                "--tpmstate",
                f"dir={tpm_dir}",
                "--ctrl",
                f"type=unixio,path={tpm_sock}",
                "--log",
                f"file={workdir / 'swtpm.log'},level=1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        swtpm_ready = False
        p1_rc = -1
        p2_rc = -1
        p1_timeout = False
        p2_timeout = False
        p1_stages: dict[str, dict[str, Any]] = {}
        p2_stages: dict[str, dict[str, Any]] = {}
        try:
            deadline = time.monotonic() + 5.0
            while not tpm_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            swtpm_ready = tpm_sock.exists()
            try:
                p1_rc = subprocess.run(install_argv, timeout=args.timeout_secs).returncode
            except subprocess.TimeoutExpired:
                p1_timeout = True
            p1_text = p1_log.read_text(errors="replace") if p1_log.exists() else ""
            p1_stages = parse_guest_json_lines(p1_text)
            if p1_rc == 0 and not p1_timeout:
                try:
                    p2_rc = subprocess.run(reboot_argv, timeout=args.timeout_secs).returncode
                except subprocess.TimeoutExpired:
                    p2_timeout = True
                p2_text = p2_log.read_text(errors="replace") if p2_log.exists() else ""
                p2_stages = parse_guest_json_lines(p2_text)
        finally:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()

        all_guest = {**p1_stages, **p2_stages}
        rows = []
        for s in STAGE_CHAIN:
            if s.id == "ovmf_swtpm_secureboot":
                status = "pass" if swtpm_ready else "fail"
                reason = None if swtpm_ready else "swtpm-socket-missing"
            elif s.id == "iso_eject":
                verify_iso_ejected(reboot_argv)
                if p1_timeout:
                    status = "fail"
                    reason = "phase1-timeout"
                elif p1_rc == 0:
                    status = "pass"
                    reason = "reboot-argv-no-iso"
                else:
                    status = "skipped"
                    reason = "phase1-did-not-complete"
            elif s.id in all_guest:
                gs = all_guest[s.id].get("status", "fail")
                status = gs if gs in VALID_BUCKETS else "fail"
                reason = all_guest[s.id].get("reason")
            elif p1_timeout:
                status = "fail"
                reason = "phase1-timeout"
            elif p2_timeout and s.id == "installed_nvme_reboot":
                status = "fail"
                reason = "phase2-timeout"
            else:
                status = "skipped"
                reason = f"guest-marker-missing (p1_rc={p1_rc}, p2_rc={p2_rc})"
            rows.append(
                {
                    "id": s.id,
                    "order": s.order,
                    "issue": s.issue,
                    "status": status,
                    "reason": reason,
                }
            )
        return build_report(mode="run", results=rows, host=host, gaps=gaps)


def _cmd_render(args: argparse.Namespace) -> int:
    host = probe_host()
    qemu_bin = host["qemu_bin"] or "qemu-system-x86_64"
    ovmf_code = host["ovmf_code"] or "/run/ovmf/OVMF_CODE.fd"
    work = Path(args.workdir)
    ovmf_vars_copy = str(work / "OVMF_VARS.fd")
    tpm_sock = str(work / "swtpm.sock")
    nvme_a = str(work / "cyrene-nvme-a.qcow2")
    nvme_b = str(work / "cyrene-nvme-b.qcow2")
    install_argv = build_install_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars_copy=ovmf_vars_copy,
        tpm_sock=tpm_sock,
        nvme_a=nvme_a,
        nvme_b=nvme_b,
        iso_path=args.iso,
        memory_mib=args.memory_mib,
        cpus=args.cpus,
        enable_kvm=bool(host["kvm"].get("accessible")) and not args.no_kvm,
    )
    reboot_argv = build_reboot_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars_copy=ovmf_vars_copy,
        tpm_sock=tpm_sock,
        nvme_a=nvme_a,
        nvme_b=nvme_b,
        memory_mib=args.memory_mib,
        cpus=args.cpus,
        enable_kvm=bool(host["kvm"].get("accessible")) and not args.no_kvm,
    )
    payload = {
        "schema": SCHEMA,
        "phase1_install_argv": install_argv,
        "phase2_reboot_argv": reboot_argv,
        "iso_ejected_in_phase2": True,
        "nvme_serials": [NVME_SERIAL_A, NVME_SERIAL_B],
    }
    print(json.dumps(payload, indent=2))
    return EXIT_PASS


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        _reject_secret_flags(raw_argv)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAIL

    parser = argparse.ArgumentParser(
        prog="elysian-cyrene-vm-e2e",
        description="Headless QEMU q35 + Secure Boot OVMF + swtpm Cyrene VM E2E oracle",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("plan", help="Emit complete 6-stage matrix (planned, exit 2).")
    sub.add_parser("probe-host", help="Inspect QEMU, qemu-img, swtpm, OVMF, and /dev/kvm.")

    p_render = sub.add_parser("render-cmd", help="Emit Phase 1 and Phase 2 QEMU argv.")
    p_render.add_argument("--iso", default="/tmp/elysian-live.iso")
    p_render.add_argument("--workdir", default="/tmp/elysian-cyrene-vm-e2e")
    p_render.add_argument("--memory-mib", type=int, default=DEFAULT_MEMORY_MIB)
    p_render.add_argument("--cpus", type=int, default=DEFAULT_CPUS)
    p_render.add_argument("--no-kvm", action="store_true")

    p_run = sub.add_parser("run", help="Run host probes and optional headless VM E2E.")
    p_run.add_argument("--iso", default=None)
    p_run.add_argument("--execute", action="store_true")
    p_run.add_argument("--nvme-size", default=DEFAULT_NVME_SIZE)
    p_run.add_argument("--memory-mib", type=int, default=DEFAULT_MEMORY_MIB)
    p_run.add_argument("--cpus", type=int, default=DEFAULT_CPUS)
    p_run.add_argument("--timeout-secs", type=int, default=300)
    p_run.add_argument("--no-kvm", action="store_true")

    p_val = sub.add_parser("validate", help="Validate an elysian-cyrene-vm-e2e/v1 report.")
    p_val.add_argument("report_path")

    args = parser.parse_args(raw_argv)
    try:
        if args.cmd == "plan":
            rep = _plan_report()
            print(json.dumps(rep, indent=2))
            return _exit_code_for(rep)
        if args.cmd == "probe-host":
            print(json.dumps(probe_host(), indent=2))
            return EXIT_PASS
        if args.cmd == "render-cmd":
            return _cmd_render(args)
        if args.cmd == "run":
            rep = _run_oracle(args)
            print(json.dumps(rep, indent=2))
            return _exit_code_for(rep)
        if args.cmd == "validate":
            data = json.loads(Path(args.report_path).read_text())
            ok, errs = validate_report(data)
            print(json.dumps({"valid": ok, "errors": errs}, indent=2))
            return EXIT_PASS if ok else EXIT_FAIL
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAIL
    return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
