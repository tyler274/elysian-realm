#!/usr/bin/env python3
"""Automated QEMU/OVMF Secure Boot + swtpm + KVM E2E for `example-full-stack-desktop` (`DAB-774`).

Reuses `cyrene-vm-e2e-soak` (`SwtpmProc`, `QemuConsole`, `capture_screenshot`,
`validate_ephemeral_path`) and `hid-app-e2e` (`build_display_args`). Never
touches host block devices, live ZFS pools, `/boot`, or `/var/lib/sbctl`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

HERE = Path(__file__).resolve().parent
SOAK_DIR = HERE.parent / "cyrene-vm-e2e-soak"
HID_DIR = HERE.parent / "hid-app-e2e"
for _p in (SOAK_DIR, HID_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import live_bringup as lb  # noqa: E402
from elysian_cyrene_vm_e2e_soak import SafetyError, validate_ephemeral_path  # noqa: E402
from hid_app_e2e import (  # noqa: E402
    build_display_args,
    user_app_launch_script,
    wayland_socket_script,
)
from qmp_helper import QmpClient  # noqa: E402

SCHEMA = "elysian-examples-full-stack-e2e/v1"
SECURE_BOOT_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
LOADER_GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
FULL_CHECKS: tuple[str, ...] = (
    "philia093-menu",
    "secureboot-on",
    "loader-is-philia093",
    "kde-desktop",
    "elymalloc-active",
    "elyld-probe",
    "zfs-root",
    "elysia-kernel-boot",
)
APP_CHECKS: tuple[str, ...] = (
    "app-konsole",
    "app-dolphin",
    "app-kate",
    "app-systemsettings",
    "app-kinfocenter",
    "no-coredumps",
    "journal-no-crash",
)
CRASH_RE = re.compile(r"segfault|SIGSEGV|SIGABRT|core dumped|\babort(ed)?\b|general protection", re.IGNORECASE)
FAST_CHECKS: tuple[str, ...] = (
    "philia093-menu",
    "secureboot-on",
    "loader-is-philia093",
    "elyld-probe",
    "zfs-root",
    "elysia-kernel-boot",
)


def parse_secure_boot_efivar(raw_bytes: bytes) -> bool:
    """Return True iff an EFI `SecureBoot` variable payload has value byte 1."""
    if len(raw_bytes) < 5:
        raise ValueError(f"SecureBoot efivar too short: {len(raw_bytes)} bytes")
    return raw_bytes[4] == 1


def parse_utf16le_efivar(raw_bytes: bytes) -> str:
    """Decode a UTF-16LE EFI variable payload after its 4-byte attribute header."""
    if len(raw_bytes) < 4:
        raise ValueError(f"efivar payload too short: {len(raw_bytes)} bytes")
    return raw_bytes[4:].decode("utf-16le", errors="replace").rstrip("\x00").strip()


def check_loader_identity(loader_info: str) -> tuple[bool, str]:
    """Strictly validate `LoaderInfo` reports `PhiLia093` and never legacy naming."""
    cleaned = loader_info.strip()
    if re.search(r"\bsprout\b", cleaned, re.IGNORECASE):
        return False, f"legacy loader name rejected: {cleaned!r}"
    if re.match(r"^PhiLia093\b", cleaned):
        return True, f"exact ({cleaned})"
    return False, f"unexpected LoaderInfo: {cleaned!r}"


def check_menu_text(ocr_text: str, serial_text: str = "") -> tuple[bool, list[str]]:
    """Verify menu shows NixOS/Elysian Realm and Elysia entries with zero `Sprout` text."""
    issues: list[str] = []
    combined = f"{ocr_text}\n{serial_text}"
    if re.search(r"\bsprout\b", ocr_text, re.IGNORECASE):
        issues.append("menu OCR contains forbidden legacy name 'Sprout'")
    if not re.search(r"(?:elysian|nixos|nix0s|real[mn])", combined, re.IGNORECASE):
        issues.append("menu output missing Elysian Realm / NixOS entry")
    if not re.search(r"\belysia\b", combined, re.IGNORECASE):
        issues.append("menu output missing Elysia entry")
    return (len(issues) == 0), issues


def parse_elyld_probe_output(output: str) -> tuple[bool, str]:
    """Validate `elysia-elyld-probe --require-elymalloc` output line."""
    m = re.search(r"(ELYLD_PROBE_OK[^\r\n]*elymalloc=yes[^\r\n]*)", output)
    if not m:
        return False, f"missing ELYLD_PROBE_OK with elymalloc=yes in: {output.strip()!r}"
    return True, m.group(1).strip()


def parse_elymalloc_maps(maps_by_comm: dict[str, str], required_comms: Sequence[str]) -> tuple[bool, list[str]]:
    """Verify each required long-lived process maps the ElyMalloc library."""
    missing: list[str] = []
    for comm in required_comms:
        text = maps_by_comm.get(comm, "")
        if not re.search(r"(?:elymalloc|libmimalloc\.so|mimalloc)", text, re.IGNORECASE):
            missing.append(comm)
    return (len(missing) == 0), missing


def parse_zfs_health(zpool_status_x: str, snapshots_out: str, prefix: str = "elysian-rebuild") -> tuple[bool, list[str]]:
    """Verify `rpool` is healthy and contains at least one rebuild snapshot."""
    issues: list[str] = []
    if "all pools are healthy" not in zpool_status_x and "pool 'rpool' is healthy" not in zpool_status_x:
        issues.append(f"rpool not healthy: {zpool_status_x.strip()!r}")
    snaps = [ln.strip() for ln in snapshots_out.splitlines() if f"@{prefix}" in ln]
    if not snaps:
        issues.append(f"no @{prefix} snapshots found in: {snapshots_out.strip()!r}")
    return (len(issues) == 0), issues


def parse_elysia_boot_serial(serial_text: str) -> tuple[bool, list[str]]:
    """Verify Elysia EFI banner, `ELYSIA_NIXOS_SMOKE_PASS`, and `ELYSIA_EXIT=0` appear on serial."""
    issues: list[str] = []
    if not re.search(r"\[elysia-uefi\]|Elysia\s+x86_64", serial_text, re.IGNORECASE):
        issues.append("missing Elysia boot banner on serial")
    if "ELYSIA_NIXOS_SMOKE_PASS" not in serial_text:
        issues.append("missing ELYSIA_NIXOS_SMOKE_PASS marker on serial")
    if "ELYSIA_EXIT=0" not in serial_text:
        issues.append("missing ELYSIA_EXIT=0 marker on serial")
    return (len(issues) == 0), issues


def parse_coredumpctl(output: str) -> tuple[bool, str]:
    """`coredumpctl list` must report no coredumps."""
    text = output.strip()
    if not text or "No coredumps found" in text:
        return True, "no coredumps"
    rows = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("TIME")]
    return False, f"{len(rows)} coredump row(s): {rows[0][:160] if rows else text[:160]}"


def parse_journal_crashes(output: str) -> tuple[bool, list[str]]:
    """Return crash-like lines (segfault/abort/SIGSEGV) from `journalctl -b -p err`."""
    hits = [ln.strip() for ln in output.splitlines() if CRASH_RE.search(ln)]
    return (not hits), hits[:10]


def parse_app_elymalloc_maps(output: str, app: str) -> tuple[bool, str]:
    """Parse `PID=<num>\\n<count>` from `con.run_cmd`, ignoring PTY echo `PID=$pid`."""
    m = re.search(r"(?m)^\r*PID=(\d+|none)\s*[\r\n]+(\d+)?", output)
    if not m or m.group(1) == "none":
        return False, f"{app} not running"
    count = int(m.group(2) or 0)
    return count > 0, f"pid={m.group(1)} elymalloc_maps={count}"


def _app_elymalloc_mapped(con: "lb.QemuConsole", user: str, app: str) -> tuple[bool, str]:
    out = con.run_cmd(
        f"pid=$(pgrep -u {user} -f '{app}' | tail -n1 || true); "
        f"if [ -n \"$pid\" ]; then echo PID=$pid; grep -ciE 'mimalloc|elymalloc' /proc/$pid/maps || true; else echo PID=none; fi",
        timeout_s=30.0,
        label=f"maps-{app}",
    )
    return parse_app_elymalloc_maps(out, app)


def run_app_exercise(
    con: "lb.QemuConsole", qmp_sock: Path, results_dir: Path, checks: dict[str, dict[str, Any]], user: str = "elysian"
) -> None:
    """Exercise Konsole, Dolphin, Kate, System Settings, and Info Center via USB HID."""
    wsock_out = con.run_cmd(wayland_socket_script(user), timeout_s=180.0, label="apps-wsock")
    m = re.search(r"WSOCK=(wayland-\d+)", wsock_out)
    wsock = m.group(1) if m else "wayland-1"

    # Konsole: HID-typed command writes a token to a file.
    token = f"ELYOS_APP_{secrets.token_hex(4)}"
    con.run_cmd(f"rm -f /tmp/elyos_konsole.txt\n{user_app_launch_script(user, wsock, 'elyos-app-konsole', 'konsole')}", timeout_s=60.0, label="app-konsole-launch")
    with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
        qmp.type_text(f"echo {token} > /tmp/elyos_konsole.txt", press_enter=True, hold_time_ms=20, delay_ms=20)
    time.sleep(1.5)
    lb.capture_screenshot(qmp_sock, results_dir, "app-konsole")
    typed = token in con.run_cmd("cat /tmp/elyos_konsole.txt 2>/dev/null || true", timeout_s=20.0, label="app-konsole-verify")
    em_ok, em = _app_elymalloc_mapped(con, user, "konsole")
    _record(checks, "app-konsole", typed and em_ok, f"hid_typed={typed} {em}")

    # Dolphin: HID Ctrl+Shift+N creates a folder.
    box = f"/home/{user}/elyos-dolphin-box"
    con.run_cmd(
        f"rm -rf {box}; mkdir -p {box}; chown {user}:users {box}\n"
        + user_app_launch_script(user, wsock, "elyos-app-dolphin", "dolphin", box, settle_s=6),
        timeout_s=60.0,
        label="app-dolphin-launch",
    )
    with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
        qmp.click("left", x=640, y=260, width=1280, height=800, hold_time_ms=50)
        time.sleep(0.3)
        qmp.key_combo(["ctrl", "shift", "n"], hold_time_ms=50)
        time.sleep(0.8)
        qmp.type_text("elyosfolder", press_enter=True, hold_time_ms=25, delay_ms=25)
    time.sleep(1.5)
    lb.capture_screenshot(qmp_sock, results_dir, "app-dolphin")
    created = "elyosfolder" in con.run_cmd(f"ls -A {box} || true", timeout_s=20.0, label="app-dolphin-verify")
    em_ok, em = _app_elymalloc_mapped(con, user, "dolphin")
    _record(checks, "app-dolphin", created and em_ok, f"folder_created={created} {em}")

    # Kate: HID-typed text saved with Ctrl+S.
    note = f"/home/{user}/elyos-kate-note.txt"
    text = f"ElyOS Kate {secrets.token_hex(4)}"
    con.run_cmd(
        f"rm -f {note}; touch {note}; chown {user}:users {note}\n"
        + user_app_launch_script(user, wsock, "elyos-app-kate", "kate", note, settle_s=7),
        timeout_s=60.0,
        label="app-kate-launch",
    )
    with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
        qmp.click("left", x=640, y=420, width=1280, height=800, hold_time_ms=50)
        time.sleep(0.3)
        qmp.type_text(text, press_enter=True, hold_time_ms=25, delay_ms=25)
        time.sleep(0.4)
        qmp.key_combo(["ctrl", "s"], hold_time_ms=50)
    time.sleep(1.5)
    lb.capture_screenshot(qmp_sock, results_dir, "app-kate")
    saved = text in con.run_cmd(f"cat {note} 2>/dev/null || true", timeout_s=20.0, label="app-kate-verify")
    em_ok, em = _app_elymalloc_mapped(con, user, "kate")
    _record(checks, "app-kate", saved and em_ok, f"saved={saved} {em}")

    # System Settings and Info Center: launch, render, stay alive.
    for app, check in (("systemsettings", "app-systemsettings"), ("kinfocenter", "app-kinfocenter")):
        con.run_cmd(user_app_launch_script(user, wsock, f"elyos-app-{app}", app, settle_s=9), timeout_s=60.0, label=f"{check}-launch")
        lb.capture_screenshot(qmp_sock, results_dir, check)
        em_ok, em = _app_elymalloc_mapped(con, user, app)
        _record(checks, check, em_ok, f"alive {em}" if em_ok else em)

    cd_ok, cd_detail = parse_coredumpctl(
        con.run_cmd("coredumpctl list --no-pager 2>&1 || true", timeout_s=30.0, label="coredumpctl")
    )
    _record(checks, "no-coredumps", cd_ok, cd_detail)
    jr_ok, jr_hits = parse_journal_crashes(
        con.run_cmd("journalctl -b -p err --no-pager -o cat 2>&1 | tail -n 400 || true", timeout_s=60.0, label="journal-err")
    )
    _record(checks, "journal-no-crash", jr_ok, "no segfault/abort lines" if jr_ok else "; ".join(jr_hits))


def generate_ephemeral_pki(pki_dir: Path) -> tuple[str, Path, Path, Path]:
    """Generate strictly ephemeral PK/KEK/db keys inside `pki_dir` (never real keys)."""
    validate_ephemeral_path(str(pki_dir))
    keys_dir = pki_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    guid_file = pki_dir / "GUID"
    if shutil.which("sbctl"):
        conf = pki_dir / "sbctl.conf"
        conf.write_text(
            f"keydir: {keys_dir}\n"
            f"guid: {guid_file}\n"
            f"files_db: {pki_dir / 'files.db'}\n"
            f"bundles_db: {pki_dir / 'bundles.db'}\n",
            encoding="utf-8",
        )
        subprocess.run(
            ["sbctl", "--disable-landlock", "--config", str(conf), "create-keys"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    else:
        import uuid

        guid_file.write_text(f"{uuid.uuid4()}\n", encoding="utf-8")
        for role in ("PK", "KEK", "db"):
            role_dir = keys_dir / role
            role_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(role_dir / f"{role}.key"),
                    "-new",
                    "-x509",
                    "-sha256",
                    "-days",
                    "1",
                    "-subj",
                    f"/CN=Elysian Example Ephemeral {role}/",
                    "-out",
                    str(role_dir / f"{role}.pem"),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    owner_guid = guid_file.read_text(encoding="utf-8").strip()
    return (
        owner_guid,
        keys_dir / "PK" / "PK.pem",
        keys_dir / "KEK" / "KEK.pem",
        keys_dir / "db" / "db.pem",
    )


def enroll_ovmf_vars(
    ovmf_vars_in: Path,
    ovmf_vars_out: Path,
    owner_guid: str,
    pk_pem: Path,
    kek_pem: Path,
    db_pem: Path,
) -> None:
    subprocess.run(
        [
            "virt-fw-vars",
            "-i",
            str(ovmf_vars_in),
            "-o",
            str(ovmf_vars_out),
            "--set-pk",
            owner_guid,
            str(pk_pem),
            "--add-kek",
            owner_guid,
            str(kek_pem),
            "--add-db",
            owner_guid,
            str(db_pem),
            "--sb",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def build_esp_tree(
    esp_dir: Path,
    pki_dir: Path,
    philia_efi: Path,
    elysia_efi: Path,
    desktop_kernel: Path,
    desktop_initrd: Path,
    desktop_params: str,
    *,
    uki_stub: Path | None = None,
    menu_timeout: int = 5,
    default_entry: str | None = None,
) -> None:
    """Populate and sign a PhiLia093 ESP tree with NixOS + Elysia dual-boot entries."""
    validate_ephemeral_path(str(esp_dir))
    esp_dir.mkdir(parents=True, exist_ok=True)
    gen_entry: dict[str, Any] = {
        "id": 1,
        "title": "Elysian Realm (NixOS)",
        "version": "Generation 1 (full-stack desktop)",
        "sort_key": "01-nixos",
        "kernel": str(desktop_kernel),
        "initrd": str(desktop_initrd),
        "cmdline": desktop_params,
        "is_current": True,
    }
    if uki_stub is not None:
        gen_entry["uki_stub"] = str(uki_stub)
    manifest = {
        "arch": "x86_64",
        "configuration_limit": 5,
        "auto_generate_keys": False,
        "auto_enroll_keys": False,
        "auto_enroll_reboot": False,
        "can_touch_efi_variables": False,
        "timeout": menu_timeout,
        "menu_style": "graphical",
        "bls_strict_mode": False,
        "default_entry": default_entry,
        "drivers": [],
        "generations": [gen_entry],
        "extra_profiles": [
            {
                "id": "elysia",
                "kind": "elysia",
                "title": "Elysia",
                "efi_binary": str(elysia_efi),
                "sort_key": "zz-elysia",
                "options": ["--init", "/sbin/init"],
            }
        ],
        "extra_sprout_settings": {
            "menu": {
                "theme": {
                    "preset": "elysia",
                    "title": "Elysian Realm (NixOS)",
                }
            }
        },
    }
    manifest_path = esp_dir.parent / f"manifest-{esp_dir.name}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    subprocess.run(
        [
            "philia093-nixos-tool",
            "install",
            "--esp",
            str(esp_dir),
            "--pki",
            str(pki_dir),
            "--sprout-efi",
            str(philia_efi),
            "--config",
            str(manifest_path),
            "--current-generation",
            "1",
            "--no-efibootmgr",
        ],
        check=True,
    )


def pack_gpt_fat32_esp(esp_dir: Path, img_path: Path, work_dir: Path, size_mib: int = 256) -> None:
    """Create a standalone GPT image with a single FAT32 ESP holding `esp_dir`."""
    part_img = work_dir / f"{img_path.name}.part"
    with img_path.open("wb") as fh:
        fh.truncate(size_mib * 1024 * 1024)
    subprocess.run(["parted", "--script", str(img_path), "mklabel", "gpt"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(
        ["parted", "--script", str(img_path), "mkpart", "ELYSIAN_ESP", "fat32", "1MiB", f"{size_mib - 1}MiB"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(["parted", "--script", str(img_path), "set", "1", "esp", "on"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    part_mib = size_mib - 2
    with part_img.open("wb") as fh:
        fh.truncate(part_mib * 1024 * 1024)
    subprocess.run(["mkfs.vfat", "-F", "32", "-n", "ELYSIAN_ESP", str(part_img)], check=True, stdout=subprocess.DEVNULL)
    children = [str(p) for p in sorted(esp_dir.iterdir())]
    subprocess.run(["mcopy", "-s", "-i", str(part_img), *children, "::/"], check=True)
    subprocess.run(["dd", f"if={part_img}", f"of={img_path}", "bs=1M", "seek=1", "conv=notrunc", "status=none"], check=True)
    part_img.unlink(missing_ok=True)


def run_ocr_on_png(png_path: Path) -> str:
    if not shutil.which("tesseract") or not png_path.is_file():
        return ""
    res = subprocess.run(
        ["tesseract", str(png_path), "stdout", "--psm", "6"],
        capture_output=True,
        text=True,
    )
    return res.stdout if res.returncode == 0 else ""


def record_timing(timings_s: dict[str, float], name: str, start_t: float, end_t: float | None = None) -> float:
    """Record a rounded elapsed duration in seconds into `timings_s`."""
    now = time.monotonic() if end_t is None else end_t
    elapsed = round(max(0.0, now - start_t), 3)
    timings_s[name] = elapsed
    return elapsed


def parse_serial_timing_markers(desktop_serial: str, elysia_serial: str = "") -> dict[str, float | None]:
    """Extract guest kernel timestamp milestones (seconds) from serial logs."""
    ts_re = re.compile(r"\[\s*(\d+\.\d+)\]")

    def _first_ts(text: str, pattern: str) -> float | None:
        m = re.search(rf"\[\s*(\d+\.\d+)\][^\r\n]*(?:{pattern})", text)
        return float(m.group(1)) if m else None

    def _last_ts(text: str) -> float | None:
        matches = ts_re.findall(text)
        return float(matches[-1]) if matches else None

    return {
        "desktop_poweroff_s": _first_ts(desktop_serial, r"reboot:\s*Power down"),
        "desktop_last_kernel_ts_s": _last_ts(desktop_serial),
        "elysia_virtio_blk_s": _first_ts(elysia_serial, r"virtio-blk online"),
        "elysia_tpm2_s": _first_ts(elysia_serial, r"detected ACPI TPM2"),
        "elysia_philia_handoff_s": _first_ts(elysia_serial, r"verified philia093 handoff"),
        "elysia_root_mounted_s": _first_ts(elysia_serial, r"Mounted x86_64 root FS"),
        "elysia_init_exit_s": _first_ts(elysia_serial, r"Init process \(PID 1\) exited cleanly"),
    }


def _record(results: dict[str, dict[str, Any]], name: str, ok: bool, detail: str) -> None:
    results[name] = {"status": "pass" if ok else "fail", "detail": detail}
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)


def _ensure_kvm() -> None:
    if not Path("/dev/kvm").exists():
        raise RuntimeError("Missing /dev/kvm: full-stack boot E2E requires KVM acceleration")


def _extract_marked_block(text: str, marker: str) -> str:
    m = re.search(rf"__BEGIN_{re.escape(marker)}__\r?\n(.*?)\r?\n__END_{re.escape(marker)}__", text, re.DOTALL)
    return m.group(1) if m else ""


def _send_and_capture(console: lb.QemuConsole, cmd: str, marker: str, timeout_s: float = 30.0) -> str:
    full_cmd = f"printf '\\n%s%s\\n' '__BEGIN_' '{marker}__'; {cmd}; printf '\\n%s%s\\n' '__END_' '{marker}__'"
    start = console.mark()
    console.send_line(full_cmd)
    end_marker = f"__END_{marker}__"
    chunk = console.wait_for(rf"^{re.escape(end_marker)}$", offset=start, timeout_s=timeout_s, label=marker)
    return _extract_marked_block(chunk, marker)


def _build_qemu_argv(
    *,
    ovmf_code: Path,
    ovmf_vars: Path,
    tpm_sock: Path,
    qmp_sock: Path,
    esp_img: Path,
    rpool_img: Path | None,
    elysia_combined: Path,
    mem_mib: int = 4096,
    cpus: int = 4,
    gpu_hostmem_bytes: int = 1073741824,
    debugcon_log: Path | None = None,
    watch: str | None = None,
) -> list[str]:
    argv = [
        "qemu-system-x86_64",
        "-M",
        "q35,smm=on",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-global",
        "ICH9-LPC.disable_s3=1",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        str(mem_mib),
        "-nodefaults",
        "-no-reboot",
        *build_display_args(watch),
        "-device",
        f"virtio-gpu-pci,xres=1280,yres=800,max_hostmem={gpu_hostmem_bytes}",
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        "usb-kbd,bus=xhci.0",
        "-device",
        "usb-tablet,bus=xhci.0",
        "-qmp",
        f"unix:{qmp_sock},server,nowait",
        "-serial",
        "stdio",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars}",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        "tpm-crb,tpmdev=tpm0",
    ]
    if debugcon_log is not None:
        argv.extend(
            [
                "-debugcon",
                f"file:{debugcon_log}",
                "-global",
                "isa-debugcon.iobase=0x402",
            ]
        )
    argv.extend(
        [
            "-drive",
            f"if=none,id=esp,format=raw,readonly=on,file={esp_img}",
            "-device",
            "virtio-blk-pci,drive=esp,bootindex=1",
        ]
    )
    if rpool_img is not None:
        argv.extend(
            [
                "-drive",
                f"if=none,id=rpool,format=raw,file={rpool_img}",
                "-device",
                "virtio-blk-pci,drive=rpool,serial=ELYSIAN-RPOOL",
            ]
        )
    argv.extend(
        [
            "-drive",
            f"if=none,id=elysia_disk,format=raw,file={elysia_combined}",
            "-device",
            "virtio-blk-pci,drive=elysia_disk,serial=ELYSIAN-ROOTFS",
        ]
    )
    return argv


def _provision_rpool_image(
    *,
    work_dir: Path,
    live_iso_dir: Path,
    desktop_seed: Path,
    ovmf_code: Path,
    ovmf_vars: Path,
    rpool_img: Path,
    toplevel: str,
    timeout_s: float = 360.0,
) -> None:
    """Create a real ZFS `rpool` disk image inside an ephemeral KVM guest."""
    isos = sorted(live_iso_dir.glob("*.iso"))
    if not isos:
        raise RuntimeError(f"No *.iso found in --live-iso-dir {live_iso_dir}")
    iso_path = isos[0]
    rpool_img.parent.mkdir(parents=True, exist_ok=True)
    tmp_img = rpool_img.with_suffix(".raw.tmp")
    with tmp_img.open("wb") as fh:
        fh.truncate(14 * 1024 * 1024 * 1024)
    ovars = work_dir / "prov-OVMF_VARS.fd"
    shutil.copyfile(ovmf_vars, ovars)
    argv = [
        "qemu-system-x86_64",
        "-M",
        "q35",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        "4",
        "-m",
        "4096",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={ovars}",
        "-drive",
        f"if=none,id=cd,format=raw,readonly=on,file={iso_path}",
        "-device",
        "virtio-blk-pci,drive=cd,bootindex=1",
        "-drive",
        f"if=none,id=tgt,format=raw,file={tmp_img}",
        "-device",
        "virtio-blk-pci,drive=tgt",
        "-drive",
        f"if=none,id=seed,format=raw,readonly=on,file={desktop_seed}",
        "-device",
        "virtio-blk-pci,drive=seed",
    ]
    con = lb.QemuConsole(argv, work_dir / "prov-serial.log", [])
    try:
        con.start()
        con.wait_for(r"(?:nixos|root)@elysian-live[^\n]*[\$#]", timeout_s=180.0, label="live-prompt")
        con.send_line("sudo -i")
        con.wait_for(r"root@elysian-live[^\n]*#", timeout_s=30.0, label="root-prompt")
        con.run_cmd(
            f"""set -euo pipefail
udevadm settle || true
sleep 2
for d in /dev/vda /dev/vdb /dev/vdc; do
  sz=$(blockdev --getsize64 "$d" 2>/dev/null || echo 0)
  if [ "$sz" -gt 10000000000 ]; then TGT="$d"; fi
  if blkid "$d" 2>/dev/null | grep -q squashfs; then SEED="$d"; fi
done
wipefs -af "$TGT"
sgdisk -Z "$TGT"
sgdisk -n 1:2048:0 -t 1:bf00 -c 1:ELYSIAN_RPOOL "$TGT"
partprobe "$TGT" || true
udevadm settle || true
sleep 2
zpool create -f -o ashift=12 -o cachefile=none -O mountpoint=none -O compression=lz4 -O atime=off -O xattr=sa -O acltype=posixacl rpool "${{TGT}}1"
zfs create -o mountpoint=legacy rpool/nixos
zfs create -o mountpoint=legacy rpool/nixos/root
zfs create -o mountpoint=legacy rpool/nixos/nix
zfs create -o mountpoint=legacy rpool/nixos/var
zfs create -o mountpoint=legacy rpool/nixos/home
mkdir -p /mnt /seed
mount -t zfs rpool/nixos/root /mnt
mkdir -p /mnt/nix /mnt/var /mnt/home /mnt/boot /mnt/etc
mount -t zfs rpool/nixos/nix /mnt/nix
mount -t zfs rpool/nixos/var /mnt/var
mount -t zfs rpool/nixos/home /mnt/home
mkdir -p /mnt/nix/store /mnt/nix/var/nix/profiles
mount -t squashfs -o ro "$SEED" /seed
cp -a /seed/store/. /mnt/nix/store/
ln -sfn {toplevel} /mnt/nix/var/nix/profiles/system
touch /mnt/etc/NIXOS
zfs snapshot -r rpool/nixos/root@elysian-rebuild-gen-1-initial
umount /seed
umount /mnt/home /mnt/var /mnt/nix /mnt
zpool sync rpool
zpool export rpool
""",
            timeout_s=timeout_s,
            label="provision-rpool",
        )
        tmp_img.replace(rpool_img)
    finally:
        con.poweroff_and_wait(timeout_s=10.0)
        if tmp_img.exists():
            tmp_img.unlink(missing_ok=True)


def run_e2e(args: argparse.Namespace) -> dict[str, Any]:
    _ensure_kvm()
    results_dir = Path(args.results).resolve()
    validate_ephemeral_path(str(results_dir))
    results_dir.mkdir(parents=True, exist_ok=True)

    checks: dict[str, dict[str, Any]] = {}
    timings_s: dict[str, float] = {}
    run_start_t = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="w49a-e2e.") as td:
        work = Path(td)
        validate_ephemeral_path(str(work))
        esp_start_t = time.monotonic()
        pki_dir = work / "pki"
        owner_guid, pk_pem, kek_pem, db_pem = generate_ephemeral_pki(pki_dir)
        enrolled_vars = work / "OVMF_VARS.enrolled.fd"
        enroll_ovmf_vars(Path(args.ovmf_vars), enrolled_vars, owner_guid, pk_pem, kek_pem, db_pem)

        esp_dir = work / "esp"
        uki_stub = Path(args.uki_stub) if args.uki_stub else None
        build_esp_tree(
            esp_dir,
            pki_dir,
            Path(args.philia_efi),
            Path(args.elysia_efi),
            Path(args.desktop_kernel),
            Path(args.desktop_initrd),
            args.desktop_kernel_params,
            uki_stub=uki_stub,
            menu_timeout=5,
            default_entry=None,
        )
        esp_img = work / "esp.img"
        pack_gpt_fat32_esp(esp_dir, esp_img, work)
        record_timing(timings_s, "esp_build_s", esp_start_t)

        elysia_combined = work / "elysia-combined.ext4"
        shutil.copyfile(args.elysia_rootfs_combined, elysia_combined)
        elysia_combined.chmod(0o644)

        if args.rpool_image:
            rpool_img = Path(args.rpool_image)
        else:
            if not args.live_iso_dir or not args.desktop_seed:
                raise RuntimeError("Cold rpool provisioning requires --live-iso-dir and --desktop-seed")
            cache_root = Path(args.cache_dir) if args.cache_dir else (Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "elysian-e2e")
            cache_key = args.cache_key or "nocache"
            rpool_img = cache_root / f"rpool-{cache_key}.raw"
            if not rpool_img.is_file():
                prov_start_t = time.monotonic()
                print(f"[provision] creating cold ZFS rpool image at {rpool_img}", flush=True)
                _provision_rpool_image(
                    work_dir=work,
                    live_iso_dir=Path(args.live_iso_dir),
                    desktop_seed=Path(args.desktop_seed),
                    ovmf_code=Path(args.ovmf_code),
                    ovmf_vars=Path(args.ovmf_vars),
                    rpool_img=rpool_img,
                    toplevel=args.desktop_toplevel,
                )
                record_timing(timings_s, "rpool_provision_s", prov_start_t)
            else:
                print(f"[provision] reusing cached rpool image {rpool_img}", flush=True)

        # Boot 1: PhiLia093 -> NixOS desktop
        tpm1 = lb.SwtpmProc("swtpm", work / "tpm1")
        tpm1.start()
        vars1 = work / "OVMF_VARS.boot1.fd"
        shutil.copyfile(enrolled_vars, vars1)
        qmp1 = work / "qmp1.sock"
        argv1 = _build_qemu_argv(
            ovmf_code=Path(args.ovmf_code),
            ovmf_vars=vars1,
            tpm_sock=tpm1.sock_path,
            qmp_sock=qmp1,
            esp_img=esp_img,
            rpool_img=rpool_img,
            elysia_combined=elysia_combined,
            watch=args.watch,
        )
        con1 = lb.QemuConsole(argv1, results_dir / "desktop-serial.log", [])
        boot1_start_t = time.monotonic()
        try:
            con1.start()
            # Wait deterministically for PhiLia093's graphical menu banner before capturing PNG.
            try:
                con1.wait_for(r"graphical boot menu opened", timeout_s=45.0, label="philia093-menu")
                record_timing(timings_s, "boot1_menu_s", boot1_start_t)
                time.sleep(1.0)
            except Exception:
                pass
            menu_png_info = lb.capture_screenshot(qmp1, results_dir, "philia093-menu")
            menu_ocr = run_ocr_on_png(Path(menu_png_info.get("png_path", results_dir / "philia093-menu.png")))
            # Wait for serial root shell or login prompt (empty password for VM test root).
            matched = con1.wait_for(
                r"(?:root@elysian-full-stack[^\n]*#|elysian-full-stack login:)",
                timeout_s=args.timeout,
                label="desktop-root-shell",
            )
            if "elysian-full-stack login:" in matched and not re.search(r"root@elysian-full-stack[^\n]*#", matched):
                con1.send_line("root")
                con1.wait_for(r"root@elysian-full-stack[^\n]*#", timeout_s=30.0, label="desktop-root-login")
            record_timing(timings_s, "boot1_root_shell_s", boot1_start_t)

            ok_menu, menu_issues = check_menu_text(menu_ocr, con1.text_since(0))
            _record(checks, "philia093-menu", ok_menu, "menu rendered without Sprout" if ok_menu else "; ".join(menu_issues))

            sb_hex = _send_and_capture(
                con1,
                f"od -An -tx1 /sys/firmware/efi/efivars/SecureBoot-{SECURE_BOOT_GUID} | tr -d ' \\n'",
                "SB",
            ).strip()
            sb_ok = parse_secure_boot_efivar(bytes.fromhex(sb_hex)) if len(sb_hex) >= 10 else False
            _record(checks, "secureboot-on", sb_ok, f"SecureBoot efivar hex={sb_hex}")

            li_hex = _send_and_capture(
                con1,
                f"od -An -tx1 /sys/firmware/efi/efivars/LoaderInfo-{LOADER_GUID} | tr -d ' \\n'",
                "LI",
            ).strip()
            li_str = parse_utf16le_efivar(bytes.fromhex(li_hex)) if len(li_hex) >= 8 else ""
            li_ok, li_detail = check_loader_identity(li_str)
            _record(checks, "loader-is-philia093", li_ok, li_detail)

            probe_out = _send_and_capture(con1, "elysia-elyld-probe --require-elymalloc 2>&1", "ELYLD")
            probe_ok, probe_detail = parse_elyld_probe_output(probe_out)
            _record(checks, "elyld-probe", probe_ok, probe_detail)

            zpool_out = _send_and_capture(con1, "zpool status -x 2>&1", "ZPOOL")
            snaps_out = _send_and_capture(con1, "zfs list -t snapshot -H -o name 2>&1", "ZSNAP")
            zfs_ok, zfs_issues = parse_zfs_health(zpool_out, snaps_out)
            _record(checks, "zfs-root", zfs_ok, "rpool healthy + rebuild snapshot present" if zfs_ok else "; ".join(zfs_issues))

            if not args.fast:
                # Wait until SDDM greeter has actually rendered (frame > 100 KiB) before HID login.
                for _ in range(20):
                    sddm_info = lb.capture_screenshot(qmp1, results_dir, "sddm")
                    if sddm_info.get("bytes", 0) >= 100_000:
                        break
                    time.sleep(2.0)
                time.sleep(1.5)
                # Interactive login via QMP HID (user elysian, empty password).
                with QmpClient(str(qmp1), timeout_sec=15.0) as qmp:
                    qmp.send_key(["ret"])
                # Wait for plasmashell + kwin_wayland.
                desktop_ok = False
                maps_by_comm: dict[str, str] = {}
                deadline = time.monotonic() + 90.0
                while time.monotonic() < deadline:
                    ps_out = _send_and_capture(con1, "pgrep -a plasmashell; pgrep -a kwin_wayland", "PS")
                    if "plasmashell" in ps_out and "kwin_wayland" in ps_out:
                        desktop_ok = True
                        break
                    time.sleep(2.0)
                time.sleep(15.0)
                lb.capture_screenshot(qmp1, results_dir, "kde-desktop")
                record_timing(timings_s, "boot1_kde_ready_s", boot1_start_t)
                _record(checks, "kde-desktop", desktop_ok, "SDDM HID login reached KDE Plasma 6 Wayland")

                for comm in ("plasmashell", "kwin_wayland", "kded6"):
                    maps_by_comm[comm] = _send_and_capture(
                        con1,
                        f"pid=$(pgrep -f '/bin/{comm}( |$)' | tail -n1); test -n \"$pid\" && grep -iE 'mimalloc|elymalloc' /proc/$pid/maps || true",
                        f"MAPS_{comm.upper()}",
                    )
                em_mapped = [c for c, txt in maps_by_comm.items() if re.search(r"(?:elymalloc|libmimalloc\.so|mimalloc)", txt, re.IGNORECASE)]
                em_ok = ("plasmashell" in em_mapped) and (len(em_mapped) >= 2)
                em_detail = f"mapped in: {','.join(em_mapped)}" if em_mapped else "no ElyMalloc mappings found"
                _record(checks, "elymalloc-active", em_ok, em_detail)

                # App-exercise phase (DAB-781): reuse hid-app-e2e launch helpers.
                apps_start_t = time.monotonic()
                run_app_exercise(con1, qmp1, results_dir, checks)
                record_timing(timings_s, "boot1_apps_s", apps_start_t)
        finally:
            record_timing(timings_s, "boot1_total_s", boot1_start_t)
            con1.poweroff_and_wait(timeout_s=10.0)
            if con1.proc is not None and con1.proc.poll() is None:
                con1.proc.kill()
                con1.proc.wait(timeout=5.0)
            tpm1.stop()
            if tpm1.proc is not None and tpm1.proc.poll() is None:
                tpm1.proc.wait(timeout=5.0)

        # Boot 2: PhiLia093 -> Elysia x86_64 EFI kernel
        # Match passing Boot 1's QEMU resources identically and capture OVMF debugcon,
        # swtpm log, and a diagnostic screenshot on failure/timeout.
        esp_elysia_dir = work / "esp-elysia"
        build_esp_tree(
            esp_elysia_dir,
            pki_dir,
            Path(args.philia_efi),
            Path(args.elysia_efi),
            Path(args.desktop_kernel),
            Path(args.desktop_initrd),
            args.desktop_kernel_params,
            uki_stub=uki_stub,
            menu_timeout=0,
            default_entry="profile-elysia",
        )
        esp_elysia_img = work / "esp-elysia.img"
        pack_gpt_fat32_esp(esp_elysia_dir, esp_elysia_img, work)

        debugcon_log = results_dir / "ovmf-boot2-debug.log"
        swtpm_diag_log = results_dir / "swtpm-boot2.log"
        el_ok = False
        el_issues: list[str] = []
        boot2_start_t = time.monotonic()
        for attempt in (1, 2):
            tpm2 = lb.SwtpmProc("swtpm", work / f"tpm2-a{attempt}")
            tpm2.start()
            vars2 = work / f"OVMF_VARS.boot2-a{attempt}.fd"
            shutil.copyfile(enrolled_vars, vars2)
            qmp2 = work / f"qmp2-a{attempt}.sock"
            argv2 = _build_qemu_argv(
                ovmf_code=Path(args.ovmf_code),
                ovmf_vars=vars2,
                tpm_sock=tpm2.sock_path,
                qmp_sock=qmp2,
                esp_img=esp_elysia_img,
                rpool_img=None,
                elysia_combined=elysia_combined,
                mem_mib=4096,
                cpus=4,
                gpu_hostmem_bytes=1073741824,
                debugcon_log=debugcon_log,
            )
            con2 = lb.QemuConsole(argv2, results_dir / "elysia-serial.log", [])
            try:
                con2.start()
                start_t = time.monotonic()
                deadline = start_t + min(args.timeout, 90.0)
                while time.monotonic() < deadline:
                    txt = con2.text_since(0)
                    if "ELYSIA_EXIT=0" in txt:
                        break
                    # If OVMF produces zero bytes for 35s, capture diag screenshot and retry once.
                    if attempt == 1 and not txt.strip() and (time.monotonic() - start_t) >= 35.0:
                        try:
                            lb.capture_screenshot(qmp2, results_dir, "boot2-diag")
                        except Exception:
                            pass
                        print("[boot2] zero serial bytes after 35s; retrying once with fresh swtpm/OVMF_VARS", flush=True)
                        break
                    time.sleep(0.5)
                el_ok, el_issues = parse_elysia_boot_serial(con2.text_since(0))
                if not el_ok:
                    try:
                        lb.capture_screenshot(qmp2, results_dir, "boot2-diag")
                    except Exception:
                        pass
                if el_ok or attempt == 2 or con2.text_since(0).strip():
                    break
            finally:
                con2.poweroff_and_wait(timeout_s=5.0)
                if con2.proc is not None and con2.proc.poll() is None:
                    con2.proc.kill()
                    con2.proc.wait(timeout=5.0)
                tpm2.stop()
                if tpm2.proc is not None and tpm2.proc.poll() is None:
                    tpm2.proc.wait(timeout=5.0)
                if tpm2.log_path.is_file():
                    shutil.copyfile(tpm2.log_path, swtpm_diag_log)
        record_timing(timings_s, "boot2_elysia_s", boot2_start_t)
        _record(checks, "elysia-kernel-boot", el_ok, "Elysia banner + ELYSIA_NIXOS_SMOKE_PASS + ELYSIA_EXIT=0" if el_ok else "; ".join(el_issues))

    record_timing(timings_s, "total_s", run_start_t)
    desktop_serial_path = results_dir / "desktop-serial.log"
    elysia_serial_path = results_dir / "elysia-serial.log"
    serial_milestones_s = parse_serial_timing_markers(
        desktop_serial_path.read_text(encoding="utf-8", errors="replace") if desktop_serial_path.is_file() else "",
        elysia_serial_path.read_text(encoding="utf-8", errors="replace") if elysia_serial_path.is_file() else "",
    )
    report = {
        "schema": SCHEMA,
        "mode": "fast" if args.fast else "full",
        "checks": checks,
        "timings_s": timings_s,
        "serial_milestones_s": serial_milestones_s,
        "all_pass": all(v["status"] == "pass" for v in checks.values()),
    }
    (results_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--philia-efi", required=True)
    ap.add_argument("--elysia-efi", required=True)
    ap.add_argument("--elysia-rootfs", required=True)
    ap.add_argument("--elysia-squashfs", required=True)
    ap.add_argument("--elysia-rootfs-combined", required=True)
    ap.add_argument("--elyld-probe", required=True)
    ap.add_argument("--desktop-toplevel", required=True)
    ap.add_argument("--desktop-kernel", required=True)
    ap.add_argument("--desktop-initrd", required=True)
    ap.add_argument("--desktop-kernel-params", required=True)
    ap.add_argument("--desktop-closure", required=True)
    ap.add_argument("--uki-stub", default=None)
    ap.add_argument("--desktop-seed", default=None)
    ap.add_argument("--live-iso-dir", default=None)
    ap.add_argument("--cache-key", default=None)
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--rpool-image", default=None)
    ap.add_argument("--ovmf-code", default=os.environ.get("OVMF_CODE_PATH"))
    ap.add_argument("--ovmf-vars", default=os.environ.get("OVMF_VARS_PATH"))
    ap.add_argument("--results", default="/tmp/w49a-results")
    ap.add_argument("--timeout", type=float, default=240.0)
    ap.add_argument("--fast", action="store_true", help="Skip KDE/HID checks for CI")
    ap.add_argument("--watch", default=None, help="Optional display spec (vnc=:1 or spice=5930)")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_e2e(args)
    return 0 if report["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
