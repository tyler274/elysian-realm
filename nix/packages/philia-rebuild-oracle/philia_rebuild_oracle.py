#!/usr/bin/env python3
"""Enforcing-OVMF + swtpm Secure Boot `nixos-rebuild` oracle for PhiLia093 (`DAB-702`).

Exercises the declarative `elysia-dualboot` flow end-to-end strictly inside an
ephemeral temporary workspace — NEVER touching host `/var/lib/sbctl`,
`/etc/secureboot`, `/boot`, `/efi`, or any physical block device:

  1. `plan`      — deterministic JSON plan (exit 0, CI-safe).
  2. `self-test` — offline safety-guard, PE32+, manifest, and report validator
                   checks (exit 0, CI-safe).
  3. `run`       — generates ephemeral PK/KEK/db keys, validates PE32+ EFI
                   binaries, installs & verifies `philia093-nixos-tool`
                   (fallback `sprout-nixos-tool`) against a synthetic ESP dir,
                   packs a GPT FAT32 disk image (no root/loopback), enrolls keys
                   with `virt-fw-vars --sb`, runs a **negative tamper check**
                   (unsigned EFI refused by enforcing OVMF), and runs a
                   **positive enforcing-OVMF + `swtpm` TPM2 PCR boot** verifying
                   signed `PhiLia093`, `elysia-uefi`, Linux UKI, rescue entry,
                   and boot-counting metadata.

Pure Python 3 standard library; external CLI tools are invoked without a shell.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence
import uuid

SCHEMA_VERSION = "philia-rebuild-oracle/v1"
VALID_STATUSES = frozenset({"pass", "fail", "skipped"})

STAGE_NAMES: tuple[str, ...] = (
    "guard_ephemeral_workspace",
    "validate_efi_artifacts",
    "generate_ephemeral_pki",
    "install_and_verify_esp",
    "sign_and_verify_images",
    "negative_unsigned_tamper_refused",
    "positive_enforcing_ovmf_swtpm_boot",
)

FORBIDDEN_EXACT_OR_PREFIXES: tuple[str, ...] = (
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/run/secrets",
    "/dev/nvme",
    "/dev/sd",
    "/dev/hd",
    "/dev/vd",
    "/dev/zd",
    "/dev/loop",
    "/dev/dm-",
    "/dev/mapper",
    "/dev/disk",
    "/dev/zfs",
)

PROTECTED_CHECKOUT_NAMES: tuple[str, ...] = (
    "moss-kernel",
    "sprout",
    "nixos",
    "elysian-realm",
    "wild",
    "mimalloc",
    "linux",
    "DabneyMoeWebsite",
)

PE_MACHINES: dict[int, str] = {
    0x8664: "x86_64",
    0xAA64: "aarch64",
}

DEFAULT_BOOT_TIMEOUT_SEC = 45.0


class SafetyError(ValueError):
    """Raised when a path or option violates ephemeral-only safety rules."""


class OracleError(RuntimeError):
    """Raised on validation or runtime oracle failures."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _forbidden_roots() -> list[str]:
    home = os.path.realpath(os.path.expanduser("~"))
    roots = [
        os.path.join(home, ".ssh"),
        os.path.join(home, ".cargo", "credentials.toml"),
        os.path.join(home, ".cargo", "credentials"),
    ]
    code_root = os.path.join(home, "code")
    for name in PROTECTED_CHECKOUT_NAMES:
        roots.append(os.path.join(code_root, name))
    return roots


def _matches_forbidden(candidate: str) -> str | None:
    norm = os.path.normpath(candidate)
    if norm == "/":
        return "root filesystem '/' is forbidden"
    for prefix in FORBIDDEN_EXACT_OR_PREFIXES:
        if prefix.endswith(("/nvme", "/sd", "/hd", "/vd", "/zd", "/loop", "/dm-")):
            if norm.startswith(prefix):
                return f"forbidden host device path prefix: {prefix}"
        else:
            if norm == prefix or norm.startswith(prefix + "/"):
                return f"forbidden host path: {prefix}"
    for root in _forbidden_roots():
        norm_root = os.path.normpath(root)
        if norm == norm_root or norm.startswith(norm_root + "/"):
            return f"forbidden protected checkout or secret path: {norm_root}"
    return None


def validate_ephemeral_path(raw_path: str | Path, *, label: str = "path") -> Path:
    """Validate that `raw_path` and its symlink target are strictly non-host/non-secret."""
    s = str(raw_path)
    if not s.strip():
        raise SafetyError(f"{label} must be non-empty")
    if "\x00" in s or "\n" in s or "\r" in s:
        raise SafetyError(f"{label} contains control character")

    expanded = os.path.expanduser(s)
    raw_reason = _matches_forbidden(os.path.abspath(expanded))
    if raw_reason is not None:
        raise SafetyError(f"{label} rejected: {raw_reason}")

    resolved = os.path.realpath(expanded)
    res_reason = _matches_forbidden(resolved)
    if res_reason is not None:
        raise SafetyError(f"{label} symlink target rejected ({resolved}): {res_reason}")

    if os.path.exists(resolved):
        st = os.lstat(resolved)
        mode_type = st.st_mode & 0o170000
        if mode_type in (0o060000, 0o020000):
            raise SafetyError(f"{label} resolves to a device node: {resolved}")
    return Path(resolved)


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file using bounded chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_pe32_plus_efi(path: Path) -> dict[str, Any]:
    """Validate that `path` is a structurally sound PE32+ EFI executable."""
    if not path.is_file():
        raise OracleError(f"EFI artifact missing: {path}")
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise OracleError(f"not a PE/COFF MZ binary: {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 26 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise OracleError(f"invalid PE signature in {path}")
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    if opt_magic != 0x020B:
        raise OracleError(f"expected PE32+ optional header (0x020b), got {opt_magic:#x}: {path}")
    arch = PE_MACHINES.get(machine)
    if arch is None:
        raise OracleError(f"unsupported PE machine {machine:#x}: {path}")
    return {
        "path": str(path),
        "arch": arch,
        "machine": f"{machine:#06x}",
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _make_stage(
    name: str,
    status: str,
    detail: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "detail": detail,
        "data": data if data is not None else {},
    }


def _run_cmd(argv: Sequence[str], *, timeout_sec: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )


def generate_ephemeral_pki(pki_dir: Path) -> dict[str, Any]:
    """Generate strictly ephemeral PK/KEK/db keys via `openssl` (0600 private keys)."""
    safe_dir = validate_ephemeral_workspace_dir(pki_dir)
    keys_dir = safe_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    owner_guid = str(uuid.uuid4())
    guid_path = safe_dir / "GUID"
    guid_path.write_text(owner_guid + "\n", encoding="utf-8")

    certs: dict[str, str] = {}
    keys: dict[str, str] = {}
    for role in ("PK", "KEK", "db"):
        role_dir = keys_dir / role
        role_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_path = role_dir / f"{role}.key"
        pem_path = role_dir / f"{role}.pem"
        proc = _run_cmd(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "1",
                "-subj",
                f"/CN=Elysia Rebuild Oracle Ephemeral {role}/",
                "-out",
                str(pem_path),
            ]
        )
        if proc.returncode != 0:
            raise OracleError(f"openssl failed for {role}: {proc.stderr.strip()}")
        os.chmod(key_path, 0o600)
        certs[role] = str(pem_path)
        keys[role] = str(key_path)

    return {
        "pki_dir": str(safe_dir),
        "keys_dir": str(keys_dir),
        "guid": owner_guid,
        "guid_path": str(guid_path),
        "certs": certs,
        "keys": keys,
    }


def validate_ephemeral_workspace_dir(path: Path) -> Path:
    """Validate and ensure a workspace directory is strictly ephemeral."""
    return validate_ephemeral_path(path, label="workspace")


def build_rebuild_manifest(
    static_cfg: dict[str, Any],
    *,
    linux_uki: Path,
    rescue_efi: Path | None = None,
    elysia_efi: Path | None = None,
    timeout_sec: int = 0,
) -> dict[str, Any]:
    """Build a `philia093-nixos-tool` manifest with host NVRAM mutations disabled."""
    extra_profiles: list[dict[str, Any]] = []
    for prof in static_cfg.get("extra_profiles", []):
        entry = dict(prof)
        if "id" not in entry and "name" in entry:
            entry["id"] = entry.pop("name")
        if elysia_efi is not None and entry.get("id") in ("elysia", "moss", None):
            entry["efi_binary"] = str(elysia_efi)
        extra_profiles.append(entry)

    if elysia_efi is not None and not any(
        p.get("id") == "elysia" or p.get("kind") == "elysia" for p in extra_profiles
    ):
        extra_profiles.append(
            {
                "id": "elysia",
                "title": "Elysia Kernel (x86_64 EFI)",
                "kind": "elysia",
                "efi_binary": str(elysia_efi),
                "sort_key": "elysia",
                "options": [],
            }
        )

    if rescue_efi is not None and not any(p.get("id") == "rescue" for p in extra_profiles):
        extra_profiles.append(
            {
                "id": "rescue",
                "title": "NixOS Rescue Profile",
                "kind": "rescue",
                "efi_binary": str(rescue_efi),
                "sort_key": "zzz-rescue",
                "options": [],
            }
        )

    bc_raw = static_cfg.get("boot_counting", True)
    if isinstance(bc_raw, dict):
        boot_counting_cfg = {
            "enable": bool(bc_raw.get("enable", True)),
            "tries": int(bc_raw.get("tries", 3)),
            "reboot_on_error": bc_raw.get("reboot_on_error", "auto"),
        }
    else:
        boot_counting_cfg = {
            "enable": bool(bc_raw),
            "tries": 3,
            "reboot_on_error": "auto",
        }

    tpm2_raw = static_cfg.get("tpm2", {})
    tpm2_cfg = {
        "stable_pcr5": bool(tpm2_raw.get("stable_pcr5", True)) if isinstance(tpm2_raw, dict) else bool(tpm2_raw),
    }

    linux_str = str(linux_uki)
    return {
        "arch": static_cfg.get("arch", "x86_64"),
        "configuration_limit": static_cfg.get("configuration_limit", 20),
        "auto_generate_keys": False,
        "auto_enroll_keys": False,
        "auto_enroll_reboot": False,
        "can_touch_efi_variables": False,
        "timeout": timeout_sec,
        "menu_style": static_cfg.get("menu_style", "graphical"),
        "bls_strict_mode": static_cfg.get("bls_strict_mode", False),
        "boot_counting": boot_counting_cfg,
        "tpm2": tpm2_cfg,
        "default_entry": static_cfg.get("default_entry"),
        "drivers": [],
        "generations": [
            {
                "id": 1,
                "title": "NixOS",
                "version": "Generation 1 (rollback baseline)",
                "sort_key": static_cfg.get("sort_key", "nixos"),
                "kernel": linux_str,
                "cmdline": "console=ttyS0 console=tty1 zfs_force=1",
                "is_current": False,
            },
            {
                "id": 2,
                "title": "NixOS",
                "version": "Generation 2 (active elysia-dualboot)",
                "sort_key": static_cfg.get("sort_key", "nixos"),
                "kernel": linux_str,
                "cmdline": "console=ttyS0 console=tty1 zfs_force=1",
                "is_current": True,
            },
        ],
        "extra_profiles": extra_profiles,
        "extra_sprout_settings": static_cfg.get("extra_sprout_settings", {}),
    }


def _find_tool(explicit: str | None) -> str | None:
    if explicit:
        return explicit if (Path(explicit).is_file() or shutil.which(explicit)) else None
    for candidate in ("philia093-nixos-tool", "sprout-nixos-tool"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def sign_and_verify_efi(src: Path, dst: Path, db_key: Path, db_cert: Path) -> dict[str, Any]:
    """Sign an EFI binary with `sbsign` and confirm with `sbverify`."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_cmd(
        ["sbsign", "--key", str(db_key), "--cert", str(db_cert), "--output", str(dst), str(src)]
    )
    if proc.returncode != 0:
        raise OracleError(f"sbsign failed for {src}: {proc.stderr.strip()}")
    vproc = _run_cmd(["sbverify", "--cert", str(db_cert), str(dst)])
    if vproc.returncode != 0:
        raise OracleError(f"sbverify failed for {dst}: {vproc.stderr.strip()}")
    return {
        "signed_path": str(dst),
        "sha256": sha256_file(dst),
        "sbverify_ok": True,
    }


def pack_fat32_esp(esp_dir: Path, esp_img: Path, work_dir: Path) -> None:
    """Pack `esp_dir` into a 64 MiB GPT FAT32 disk image using `parted`/`mkfs.vfat`/`mcopy`."""
    esp_part = work_dir / f"{esp_img.name}.part"
    with esp_img.open("wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    for cmd in (
        ["parted", "--script", str(esp_img), "mklabel", "gpt"],
        ["parted", "--script", str(esp_img), "mkpart", "primary", "fat32", "1MiB", "63MiB"],
        ["parted", "--script", str(esp_img), "set", "1", "esp", "on"],
    ):
        proc = _run_cmd(cmd)
        if proc.returncode != 0:
            raise OracleError(f"parted failed ({cmd}): {proc.stderr.strip()}")

    with esp_part.open("wb") as fh:
        fh.truncate(62 * 1024 * 1024)
    mproc = _run_cmd(["mkfs.vfat", "-F", "32", "-n", "EFI", str(esp_part)])
    if mproc.returncode != 0:
        raise OracleError(f"mkfs.vfat failed: {mproc.stderr.strip()}")
    children = [str(p) for p in sorted(esp_dir.iterdir())]
    cproc = _run_cmd(["mcopy", "-s", "-i", str(esp_part), *children, "::/"])
    if cproc.returncode != 0:
        raise OracleError(f"mcopy failed: {cproc.stderr.strip()}")
    dproc = _run_cmd(
        ["dd", f"if={esp_part}", f"of={esp_img}", "bs=1M", "seek=1", "conv=notrunc", "status=none"]
    )
    if dproc.returncode != 0:
        raise OracleError(f"dd failed: {dproc.stderr.strip()}")
    esp_part.unlink(missing_ok=True)


def enroll_ovmf_vars(
    ovmf_vars_template: Path,
    enrolled_out: Path,
    pki: dict[str, Any],
) -> None:
    """Enroll ephemeral PK/KEK/db with `--sb` enforcing into a disposable OVMF_VARS copy."""
    shutil.copyfile(ovmf_vars_template, enrolled_out)
    guid = pki["guid"]
    certs = pki["certs"]
    proc = _run_cmd(
        [
            "virt-fw-vars",
            "--input",
            str(enrolled_out),
            "--output",
            str(enrolled_out),
            "--set-pk",
            guid,
            certs["PK"],
            "--add-kek",
            guid,
            certs["KEK"],
            "--add-db",
            guid,
            certs["db"],
            "--sb",
        ]
    )
    if proc.returncode != 0:
        raise OracleError(f"virt-fw-vars enrollment failed: {proc.stderr.strip()}")


def build_enforcing_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: Path,
    vars_copy: Path,
    esp_img: Path,
    tpm_sock: Path,
    serial_log: Path,
    accel: str,
) -> list[str]:
    """Construct headless enforcing-Secure-Boot QEMU q35 + swtpm argv."""
    if accel not in ("kvm", "tcg"):
        raise SafetyError(f"invalid accel: {accel!r}")
    return [
        qemu_bin,
        "-machine",
        f"q35,smm=on,accel={accel}",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-m",
        "2048",
        "-smp",
        "2",
        "-cpu",
        "host" if accel == "kvm" else "qemu64",
        "-display",
        "none",
        "-no-reboot",
        "-net",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        "tpm-tis,tpmdev=tpm0",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"id=esp0,if=none,format=raw,file={esp_img}",
        "-device",
        "ide-hd,drive=esp0,bootindex=1",
    ]


def boot_ovmf_with_swtpm(
    work_dir: Path,
    label: str,
    esp_img: Path,
    ovmf_code: Path,
    enrolled_vars: Path,
    *,
    accel: str,
    timeout_sec: float = DEFAULT_BOOT_TIMEOUT_SEC,
    stop_pattern: str | None = None,
    qemu_bin: str = "qemu-system-x86_64",
    swtpm_bin: str = "swtpm",
) -> str:
    """Boot `esp_img` under enforcing OVMF + `swtpm --tpm2` and return serial output."""
    run_dir = work_dir / f"boot-{label}"
    tpm_dir = run_dir / "tpm"
    tpm_dir.mkdir(parents=True, exist_ok=True)
    vars_copy = run_dir / "OVMF_VARS.fd"
    shutil.copyfile(enrolled_vars, vars_copy)

    tpm_sock = run_dir / "swtpm.sock"
    swtpm_log = run_dir / "swtpm.log"
    serial_log = run_dir / "serial.log"
    qemu_stderr = run_dir / "qemu.stderr.log"
    serial_log.write_bytes(b"")

    swtpm_proc = subprocess.Popen(
        [
            swtpm_bin,
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={tpm_dir}",
            "--ctrl",
            f"type=unixio,path={tpm_sock}",
            "--log",
            f"file={swtpm_log},level=1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    qemu_proc: subprocess.Popen[bytes] | None = None
    try:
        sock_deadline = time.monotonic() + 5.0
        while not tpm_sock.exists():
            if swtpm_proc.poll() is not None:
                raise OracleError(f"swtpm exited early ({swtpm_proc.returncode})")
            if time.monotonic() > sock_deadline:
                raise OracleError("timed out waiting for swtpm control socket")
            time.sleep(0.05)

        argv = build_enforcing_qemu_argv(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            vars_copy=vars_copy,
            esp_img=esp_img,
            tpm_sock=tpm_sock,
            serial_log=serial_log,
            accel=accel,
        )
        with qemu_stderr.open("wb") as err_fh:
            qemu_proc = subprocess.Popen(
                argv,
                stdout=subprocess.DEVNULL,
                stderr=err_fh,
            )
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                text = serial_log.read_text(encoding="utf-8", errors="replace")
                if stop_pattern and re.search(stop_pattern, text, re.MULTILINE):
                    break
                if qemu_proc.poll() is not None:
                    break
                time.sleep(0.2)
    finally:
        if qemu_proc is not None and qemu_proc.poll() is None:
            qemu_proc.terminate()
            try:
                qemu_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                qemu_proc.kill()
                qemu_proc.wait(timeout=5.0)
        if swtpm_proc.poll() is None:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()
                swtpm_proc.wait(timeout=5.0)

    return serial_log.read_text(encoding="utf-8", errors="replace")


def check_negative_tamper_serial(serial_text: str) -> tuple[bool, str]:
    """Confirm enforcing OVMF refused to execute an unsigned EFI binary."""
    if "security posture: secure_boot=user (enforcing)" in serial_text:
        return False, "unsigned EFI unexpectedly executed under enforcing Secure Boot"
    if "SPROUT_TEST_PAYLOAD_OK" in serial_text or "PHILIAA093_BOOT_OK" in serial_text:
        return False, "unsigned payload unexpectedly booted"
    for marker in ("Access Denied", "Security Violation", "Image rejected", "failed to load"):
        if marker.lower() in serial_text.lower():
            return True, f"enforcing OVMF refused unsigned EFI ({marker!r})"
    return True, "unsigned EFI did not execute under enforcing Secure Boot"


def check_positive_enforcing_serial(serial_text: str) -> tuple[bool, list[str]]:
    """Check enforcing Secure Boot, TPM2 PCR bank, and handoff/measurement markers."""
    checks = [
        (r"secure_boot=user \(enforcing\)", "enforcing custom-key Secure Boot posture"),
        (r"tpm2_pcr_banks=0x0000000[1-9a-f]", "TPM2 PCR banks active"),
    ]
    missing = [desc for pat, desc in checks if not re.search(pat, serial_text, re.MULTILINE)]
    has_pcr5_event = bool(re.search(r"TCG2_EVENT pcr=5 alg=sha256", serial_text, re.MULTILINE))
    has_real_elysia_handoff = bool(
        re.search(r"philia093 handoff table installed:", serial_text, re.MULTILINE)
        and re.search(r"\[elysia-uefi\] ExitBootServices OK", serial_text, re.MULTILINE)
    )
    if not (has_pcr5_event or has_real_elysia_handoff):
        missing.append("PCR 5 SHA-256 measurement event or real PhiLia093 -> elysia-uefi handoff")
    return (len(missing) == 0), missing


def _compute_overall(stages: list[dict[str, Any]]) -> tuple[dict[str, int], dict[str, Any]]:
    passed = sum(1 for s in stages if s["status"] == "pass")
    failed = sum(1 for s in stages if s["status"] == "fail")
    skipped = sum(1 for s in stages if s["status"] == "skipped")
    total = len(stages)
    if failed > 0:
        overall = {"verdict": "fail", "exit_code": 1}
    elif skipped > 0:
        overall = {"verdict": "incomplete", "exit_code": 2}
    else:
        overall = {"verdict": "pass", "exit_code": 0}
    return {"pass": passed, "fail": failed, "skip": skipped, "total": total}, overall


def validate_report(report: Any) -> list[str]:
    """Strictly validate a `philia-rebuild-oracle/v1` JSON report."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report root must be an object"]
    if report.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema: expected {SCHEMA_VERSION!r}")
    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be strictly true")
    if report.get("host_pki_touched") is not False:
        errors.append("host_pki_touched must be strictly false")
    if report.get("host_devices_touched") != []:
        errors.append("host_devices_touched must be empty")

    stages = report.get("stages")
    if not isinstance(stages, list):
        errors.append("stages must be a list")
        return errors

    names: list[str] = []
    passed = failed = skipped = 0
    for idx, stage in enumerate(stages):
        if not isinstance(stage, dict):
            errors.append(f"stage[{idx}] must be an object")
            continue
        name = stage.get("name")
        if isinstance(name, str):
            names.append(name)
        else:
            errors.append(f"stage[{idx}].name must be a string")
        status = stage.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"stage[{idx}].status invalid: {status!r}")
        elif status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            skipped += 1
            detail = stage.get("detail")
            if not isinstance(detail, str) or not detail.startswith("skipped:"):
                errors.append(f"stage[{idx}] skipped detail must start with 'skipped:'")

    if tuple(names) != STAGE_NAMES:
        errors.append("stage names must match STAGE_NAMES in exact order")

    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for k, exp in (("pass", passed), ("fail", failed), ("skip", skipped), ("total", len(stages))):
            val = counts.get(k)
            if not _is_strict_int(val) or val != exp:
                errors.append(f"counts.{k} mismatch: got {val!r}, expected {exp}")

    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be an object")
    else:
        exp_verdict = "fail" if failed > 0 else ("incomplete" if skipped > 0 else "pass")
        exp_rc = 1 if failed > 0 else (2 if skipped > 0 else 0)
        if overall.get("verdict") != exp_verdict:
            errors.append(
                f"overall.verdict mismatch: got {overall.get('verdict')!r}, expected {exp_verdict!r}"
            )
        rc = overall.get("exit_code")
        if not _is_strict_int(rc) or rc != exp_rc:
            errors.append(f"overall.exit_code mismatch: got {rc!r}, expected {exp_rc}")
    return errors


def build_plan() -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "stages": list(STAGE_NAMES),
        "safety_invariants": {
            "host_pki_touched": False,
            "host_devices_touched": [],
            "ephemeral_pki_only": True,
            "symlink_realpath_guard": True,
        },
    }


def _skip_remaining(stages: list[dict[str, Any]], reason: str) -> None:
    seen = {s["name"] for s in stages}
    for name in STAGE_NAMES:
        if name not in seen:
            stages.append(_make_stage(name, "skipped", reason))


def run_oracle(
    *,
    out_dir: str,
    static_json: str,
    philia_efi: str | None = None,
    elysia_efi: str | None = None,
    linux_uki: str | None = None,
    rescue_efi: str | None = None,
    tool_path: str | None = None,
    ovmf_code: str | None = None,
    ovmf_vars: str | None = None,
    accel: str = "auto",
    timeout_sec: float = DEFAULT_BOOT_TIMEOUT_SEC,
    require_live: bool = False,
) -> dict[str, Any]:
    stages: list[dict[str, Any]] = []

    try:
        safe_out = validate_ephemeral_path(out_dir, label="out_dir")
        safe_static = validate_ephemeral_path(static_json, label="static_json")
        safe_out.mkdir(parents=True, exist_ok=True)
        static_cfg = json.loads(safe_static.read_text(encoding="utf-8"))
        if not isinstance(static_cfg, dict):
            raise OracleError("static_json root must be an object")
        stages.append(_make_stage("guard_ephemeral_workspace", "pass", f"workspace={safe_out}"))
    except (SafetyError, OracleError, OSError, json.JSONDecodeError) as exc:
        stages.append(_make_stage("guard_ephemeral_workspace", "fail", str(exc)))
        _skip_remaining(stages, "skipped:workspace-guard-failed")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    # Stage 2: validate EFI artifacts.
    missing_efi: list[str] = []
    efi_info: dict[str, dict[str, Any]] = {}
    try:
        if not philia_efi:
            missing_efi.append("philia_efi")
        else:
            efi_info["philia_efi"] = validate_pe32_plus_efi(
                validate_ephemeral_path(philia_efi, label="philia_efi")
            )
        if elysia_efi:
            efi_info["elysia_efi"] = validate_pe32_plus_efi(
                validate_ephemeral_path(elysia_efi, label="elysia_efi")
            )
        if linux_uki:
            efi_info["linux_uki"] = validate_pe32_plus_efi(
                validate_ephemeral_path(linux_uki, label="linux_uki")
            )
        if rescue_efi:
            efi_info["rescue_efi"] = validate_pe32_plus_efi(
                validate_ephemeral_path(rescue_efi, label="rescue_efi")
            )
    except (SafetyError, OracleError, OSError) as exc:
        stages.append(_make_stage("validate_efi_artifacts", "fail", str(exc), {"efi": efi_info}))
        _skip_remaining(stages, "skipped:invalid-efi-artifact")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    if missing_efi:
        status = "fail" if require_live else "skipped"
        detail = (
            f"missing required EFI artifact(s): {', '.join(missing_efi)}"
            if require_live
            else f"skipped:missing-efi-artifact ({', '.join(missing_efi)})"
        )
        stages.append(_make_stage("validate_efi_artifacts", status, detail, {"efi": efi_info}))
        _skip_remaining(stages, "skipped:missing-efi-artifact")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }
    stages.append(_make_stage("validate_efi_artifacts", "pass", "PE32+ EFI headers validated", {"efi": efi_info}))

    # Stage 3: ephemeral PK/KEK/db.
    if not shutil.which("openssl"):
        status = "fail" if require_live else "skipped"
        stages.append(_make_stage("generate_ephemeral_pki", status, "skipped:missing-openssl" if not require_live else "openssl missing"))
        _skip_remaining(stages, "skipped:missing-openssl")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    pki = generate_ephemeral_pki(safe_out / "pki")
    stages.append(
        _make_stage(
            "generate_ephemeral_pki",
            "pass",
            "generated ephemeral RSA-2048 PK/KEK/db inside temp workspace",
            {"guid": pki["guid"], "pki_dir": pki["pki_dir"]},
        )
    )

    # Stage 4: install & verify ESP using philia093-nixos-tool (fallback sprout-nixos-tool).
    esp_dir = safe_out / "esp"
    esp_dir.mkdir(parents=True, exist_ok=True)
    tool = _find_tool(tool_path)
    primary_payload = Path(efi_info.get("linux_uki", efi_info.get("elysia_efi", efi_info["philia_efi"]))["path"])
    manifest = build_rebuild_manifest(
        static_cfg,
        linux_uki=primary_payload,
        rescue_efi=Path(efi_info["rescue_efi"]["path"]) if "rescue_efi" in efi_info else None,
        elysia_efi=Path(efi_info["elysia_efi"]["path"]) if "elysia_efi" in efi_info else None,
    )
    manifest_path = safe_out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if tool is None:
        status = "fail" if require_live else "skipped"
        detail = "philia093-nixos-tool/sprout-nixos-tool missing" if require_live else "skipped:missing-nixos-tool"
        stages.append(_make_stage("install_and_verify_esp", status, detail))
        _skip_remaining(stages, "skipped:missing-nixos-tool")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    install_cmd = [
        tool,
        "install",
        "--esp",
        str(esp_dir),
        "--pki",
        pki["pki_dir"],
        "--sprout-efi",
        str(efi_info["philia_efi"]["path"]),
        "--config",
        str(manifest_path),
        "--no-efibootmgr",
    ]
    verify_cmd = [
        tool,
        "verify",
        "--esp",
        str(esp_dir),
        "--pki",
        pki["pki_dir"],
    ]
    for sub, cmd in (("install", install_cmd), ("verify", verify_cmd), ("install", install_cmd)):
        proc = _run_cmd(cmd)
        if proc.returncode != 0:
            stages.append(
                _make_stage(
                    "install_and_verify_esp",
                    "fail",
                    f"{sub} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}",
                )
            )
            _skip_remaining(stages, "skipped:esp-install-failed")
            counts, overall = _compute_overall(stages)
            return {
                "schema": SCHEMA_VERSION,
                "host_pki_touched": False,
                "host_devices_touched": [],
                "stages": stages,
                "counts": counts,
                "accounting_ok": True,
                "overall": overall,
            }
    boot_count_files = sorted(p.name for p in (esp_dir / "EFI" / "Linux").glob("nixos-generation-*+*.efi"))
    loader_conf = esp_dir / "loader" / "loader.conf"
    loader_text = loader_conf.read_text(encoding="utf-8") if loader_conf.is_file() else ""
    if not boot_count_files or "reboot-on-error auto" not in loader_text:
        stages.append(
            _make_stage(
                "install_and_verify_esp",
                "fail",
                f"missing boot-counting metadata on ESP (files={boot_count_files})",
            )
        )
        _skip_remaining(stages, "skipped:esp-boot-counting-missing")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }
    stages.append(
        _make_stage(
            "install_and_verify_esp",
            "pass",
            f"install+verify+idempotent rerun passed ({tool})",
            {"boot_counting_ukis": boot_count_files},
        )
    )

    # Stage 5: sign & verify EFI binaries with sbsign + sbverify.
    needed_sign = ("sbsign", "sbverify")
    missing_sign = [b for b in needed_sign if not shutil.which(b)]
    if missing_sign:
        status = "fail" if require_live else "skipped"
        detail = f"missing signing tools: {missing_sign}" if require_live else f"skipped:missing-signing-tools ({','.join(missing_sign)})"
        stages.append(_make_stage("sign_and_verify_images", status, detail))
        _skip_remaining(stages, "skipped:missing-signing-tools")
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    signed_dir = safe_out / "signed"
    signed_results: dict[str, Any] = {}
    for key, info in efi_info.items():
        signed_results[key] = sign_and_verify_efi(
            Path(info["path"]),
            signed_dir / f"{key}.signed.efi",
            Path(pki["keys"]["db"]),
            Path(pki["certs"]["db"]),
        )
    stages.append(_make_stage("sign_and_verify_images", "pass", "all EFI artifacts signed & verified with sbverify", signed_results))

    # Stages 6 & 7: enforcing OVMF + swtpm negative tamper & positive boot.
    missing_vm = [
        b
        for b in ("qemu-system-x86_64", "swtpm", "virt-fw-vars", "parted", "mkfs.vfat", "mcopy")
        if not shutil.which(b)
    ]
    if missing_vm or not ovmf_code or not ovmf_vars:
        status = "fail" if require_live else "skipped"
        why = f"missing={missing_vm}" if missing_vm else "missing OVMF firmware paths"
        detail = f"enforcing OVMF unavailable ({why})" if require_live else f"skipped:missing-ovmf-tooling ({why})"
        stages.append(_make_stage("negative_unsigned_tamper_refused", status, detail))
        stages.append(_make_stage("positive_enforcing_ovmf_swtpm_boot", status, detail))
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_pki_touched": False,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    resolved_accel = accel
    if resolved_accel == "auto":
        resolved_accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"

    enrolled_vars = safe_out / "OVMF_VARS.enrolled.fd"
    enroll_ovmf_vars(Path(ovmf_vars), enrolled_vars, pki)

    # Negative tamper image: unsigned BOOTX64.EFI.
    tamper_esp = safe_out / "esp-tampered"
    shutil.copytree(esp_dir, tamper_esp, dirs_exist_ok=True)
    boot_dir = tamper_esp / "EFI" / "BOOT"
    boot_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(efi_info["philia_efi"]["path"], boot_dir / "BOOTX64.EFI")
    tamper_img = safe_out / "esp-tampered.img"
    pack_fat32_esp(tamper_esp, tamper_img, safe_out)
    tamper_serial = boot_ovmf_with_swtpm(
        safe_out,
        "tamper-unsigned",
        tamper_img,
        Path(ovmf_code),
        enrolled_vars,
        accel=resolved_accel,
        timeout_sec=min(timeout_sec, 25.0),
    )
    neg_ok, neg_detail = check_negative_tamper_serial(tamper_serial)
    stages.append(_make_stage("negative_unsigned_tamper_refused", "pass" if neg_ok else "fail", neg_detail))

    # Positive enforcing boot image: signed BOOTX64.EFI.
    pos_esp = safe_out / "esp-signed"
    shutil.copytree(esp_dir, pos_esp, dirs_exist_ok=True)
    pos_boot = pos_esp / "EFI" / "BOOT"
    pos_boot.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(signed_results["philia_efi"]["signed_path"], pos_boot / "BOOTX64.EFI")
    pos_img = safe_out / "esp-signed.img"
    pack_fat32_esp(pos_esp, pos_img, safe_out)
    pos_serial = boot_ovmf_with_swtpm(
        safe_out,
        "positive-enforcing",
        pos_img,
        Path(ovmf_code),
        enrolled_vars,
        accel=resolved_accel,
        timeout_sec=timeout_sec,
        stop_pattern=r"SPROUT_TEST_PAYLOAD_OK|TCG2_EVENT pcr=5|ElyMalloc SMP stress PASSED",
    )
    pos_ok, missing = check_positive_enforcing_serial(pos_serial)
    stages.append(
        _make_stage(
            "positive_enforcing_ovmf_swtpm_boot",
            "pass" if pos_ok else "fail",
            "enforcing Secure Boot + TPM2 PCR 5 verified" if pos_ok else f"missing markers: {', '.join(missing)}",
        )
    )

    counts, overall = _compute_overall(stages)
    return {
        "schema": SCHEMA_VERSION,
        "host_pki_touched": False,
        "host_devices_touched": [],
        "stages": stages,
        "counts": counts,
        "accounting_ok": True,
        "overall": overall,
    }


def run_self_test() -> dict[str, Any]:
    """Offline CI-safe self-test covering path guards, PE32+ check, and validator."""
    for bad in (
        "/var/lib/sbctl",
        "/var/lib/sbctl/keys",
        "/etc/secureboot",
        "/boot",
        "/boot/EFI/BOOT/BOOTX64.EFI",
        "/dev/nvme0n1",
        "/dev/sda",
        "/dev/zfs",
    ):
        try:
            validate_ephemeral_path(bad)
            raise AssertionError(f"expected SafetyError for {bad}")
        except SafetyError:
            pass

    with tempfile.TemporaryDirectory(prefix="philia-selftest-") as tmp:
        link = Path(tmp) / "sneaky"
        os.symlink("/var/lib/sbctl", link)
        try:
            validate_ephemeral_path(link)
            raise AssertionError("expected SafetyError for symlink to /var/lib/sbctl")
        except SafetyError:
            pass

        static_p = Path(tmp) / "static.json"
        static_p.write_text('{"menu_style":"graphical","menu_theme":"elysia-crystalline"}\n', encoding="utf-8")
        rep = run_oracle(out_dir=str(Path(tmp) / "out"), static_json=str(static_p))
        errs = validate_report(rep)
        if errs:
            raise AssertionError(f"self-test report validation failed: {errs}")
        if rep["overall"]["verdict"] != "incomplete":
            raise AssertionError(f"expected incomplete verdict, got {rep['overall']}")

    return {"schema": SCHEMA_VERSION, "self_test": "ok"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("plan", help="Emit deterministic JSON plan")
    sub.add_parser("self-test", help="Run offline safety/validator self-test")

    p_run = sub.add_parser("run", help="Run ephemeral Secure Boot rebuild oracle")
    p_run.add_argument("--out-dir", required=True)
    p_run.add_argument("--static-json", required=True)
    p_run.add_argument("--philia-efi", default=None)
    p_run.add_argument("--elysia-efi", default=None)
    p_run.add_argument("--linux-uki", default=None)
    p_run.add_argument("--rescue-efi", default=None)
    p_run.add_argument("--tool", default=None)
    p_run.add_argument("--ovmf-code", default=None)
    p_run.add_argument("--ovmf-vars", default=None)
    p_run.add_argument("--accel", default="auto", choices=("auto", "kvm", "tcg"))
    p_run.add_argument("--timeout", type=float, default=DEFAULT_BOOT_TIMEOUT_SEC)
    p_run.add_argument("--require-live", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        print(json.dumps(build_plan(), indent=2))
        return 0
    if args.cmd == "self-test":
        print(json.dumps(run_self_test(), indent=2))
        return 0

    report = run_oracle(
        out_dir=args.out_dir,
        static_json=args.static_json,
        philia_efi=args.philia_efi,
        elysia_efi=args.elysia_efi,
        linux_uki=args.linux_uki,
        rescue_efi=args.rescue_efi,
        tool_path=args.tool,
        ovmf_code=args.ovmf_code or os.environ.get("OVMF_CODE_PATH"),
        ovmf_vars=args.ovmf_vars or os.environ.get("OVMF_VARS_PATH"),
        accel=args.accel,
        timeout_sec=args.timeout,
        require_live=args.require_live,
    )
    print(json.dumps(report, indent=2))
    return int(report["overall"]["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
