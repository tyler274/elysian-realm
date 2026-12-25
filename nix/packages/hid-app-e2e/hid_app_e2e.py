#!/usr/bin/env python3
"""Headless or interactive USB HID desktop-app E2E suite (`DAB-731`).

Drives SDDM login and KDE Plasma 6.8.4 desktop apps (Konsole + clipboard,
Dolphin file create/rename/delete, Kate create/edit/save, System Settings, and
KInfoCenter) over simulated QEMU USB HID keyboard (`usb-kbd`) and absolute
mouse (`usb-tablet`) events via QMP `input-send-event`.

Supports both CI (`--headless`, default) and local live preview (`--watch`,
accepting `vnc=:1` or `spice=5930`). Emits a differential regression JSON report
(`schema: "elysian-hid-app-e2e/v1"`) suitable for `hid_regression_compare.py`.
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
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
SOAK_DIR = HERE.parent / "cyrene-vm-e2e-soak"
if str(SOAK_DIR) not in sys.path:
    sys.path.insert(0, str(SOAK_DIR))

import live_bringup as lb  # noqa: E402
from elysian_cyrene_vm_e2e_soak import SafetyError, validate_ephemeral_path  # noqa: E402
from kde_desktop_probe import validate_kde_probe_report  # noqa: E402
from qmp_helper import QmpClient  # noqa: E402

SCHEMA = "elysian-hid-app-e2e/v1"
EXPECTED_CHECKS: tuple[str, ...] = (
    "sddm_hid_login",
    "konsole_hid_typing",
    "clipboard_roundtrip",
    "dolphin_file_ops",
    "kate_edit_save",
    "systemsettings_alive",
    "kinfocenter_alive",
    "kde_health_audit",
)


def build_display_args(watch: str | None) -> list[str]:
    """Return QEMU display argv for `--headless` (`None`) or `--watch` preview."""
    if watch is None:
        return ["-display", "none"]
    spec = watch.strip()
    if spec.startswith("vnc="):
        target = spec[len("vnc=") :].strip()
        if not re.fullmatch(r"(?:[0-9A-Za-z.\-]*):[0-9]+", target):
            raise ValueError(f"invalid VNC --watch target: {watch!r} (expected e.g. vnc=127.0.0.1:1 or vnc=:1)")
        return ["-display", f"vnc={target}"]
    if spec.startswith("spice="):
        port_s = spec[len("spice=") :].strip()
        if not port_s.isdigit() or not (1024 <= int(port_s) <= 65535):
            raise ValueError(f"invalid SPICE --watch port: {watch!r} (expected e.g. spice=5930)")
        return ["-display", "none", "-spice", f"port={int(port_s)},addr=127.0.0.1,disable-ticketing=on"]
    raise ValueError(f"unsupported --watch spec: {watch!r} (expected vnc=:N or spice=PORT)")


def validate_hid_report(report: dict[str, Any]) -> list[str]:
    """Validate structure and accounting of an `elysian-hid-app-e2e/v1` report."""
    errs: list[str] = []
    if report.get("schema") != SCHEMA:
        errs.append(f"unexpected schema: {report.get('schema')!r}")
    if report.get("mode") not in ("headless", "watch"):
        errs.append(f"invalid mode: {report.get('mode')!r}")
    checks = report.get("checks")
    if not isinstance(checks, dict):
        errs.append("checks must be an object")
    else:
        for name in EXPECTED_CHECKS:
            c = checks.get(name)
            if not isinstance(c, dict) or c.get("status") not in ("pass", "fail", "skipped"):
                errs.append(f"missing or invalid check: {name}")
    if not isinstance(report.get("latencies_ms"), dict):
        errs.append("latencies_ms must be an object")
    if not isinstance(report.get("frame_hashes"), dict):
        errs.append("frame_hashes must be an object")
    health = report.get("health")
    if not isinstance(health, dict):
        errs.append("health must be an object")
    return errs


def wayland_socket_script(desktop_user: str) -> str:
    """Root shell script that waits for Plasma and prints `WSOCK=<wayland-N>`.

    Shared with `examples-full-stack-e2e` so app exercises run identically.
    """
    return f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
for i in $(seq 1 60); do
  WSOCK=$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' 2>/dev/null | sort | head -n 1 || true)
  if [ -n "$WSOCK" ] && pgrep -u {desktop_user} -f plasmashell >/dev/null; then
    break
  fi
  sleep 2
done
sleep 6
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
test -n "$WSOCK"
echo "WSOCK=$WSOCK"
"""


def user_app_launch_script(
    desktop_user: str, wsock: str, unit: str, app: str, *app_args: str, settle_s: int = 5
) -> str:
    """Root shell script launching a KDE app inside the user's Wayland session.

    Mirrors the `systemd-run --user -M <user>@` pattern used by the HID suite.
    """
    quoted = " ".join(f'"{a}"' for a in app_args)
    return f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit={unit} -- "$(command -v {app})" {quoted} >/dev/null 2>&1 || true
sleep {settle_s}
echo "{unit.upper()}_UP"
"""


def _apply_display_override(base_argv: list[str], watch: str | None) -> list[str]:
    out = list(base_argv)
    if "-display" in out:
        idx = out.index("-display")
        if idx + 1 < len(out):
            out = out[:idx] + build_display_args(watch) + out[idx + 2 :]
    else:
        out.extend(build_display_args(watch))
    return out


def _wait_and_capture(qmp_sock: Path, out_dir: Path, stem: str, *, min_bytes: int = 0, retries: int = 1) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for _ in range(max(1, retries)):
        info = lb.capture_screenshot(qmp_sock, out_dir, stem)
        if info.get("bytes", 0) >= min_bytes:
            return info
        time.sleep(2.0)
    return info


def _extract_marked_json(text: str, begin: str, end: str) -> dict[str, Any]:
    i = text.rfind(begin)
    if i == -1:
        raise RuntimeError(f"missing JSON begin marker {begin}")
    j = text.find(end, i + len(begin))
    if j == -1:
        raise RuntimeError(f"missing JSON end marker {end}")
    return json.loads(text[i + len(begin) : j].strip())


def run_hid_suite(args: argparse.Namespace) -> dict[str, Any]:
    iso_path = Path(validate_ephemeral_path(args.iso, label="iso"))
    seed_path = Path(validate_ephemeral_path(args.seed_squashfs, label="seed_squashfs"))
    ovmf_code = Path(validate_ephemeral_path(args.ovmf_code, label="ovmf_code"))
    ovmf_vars_tmpl = Path(validate_ephemeral_path(args.ovmf_vars, label="ovmf_vars"))
    out_dir = Path(validate_ephemeral_path(args.out_dir, label="out_dir"))
    out_dir.mkdir(parents=True, exist_ok=True)
    # Validate --watch syntax early before creating any temp files.
    build_display_args(args.watch)

    work_root = Path(tempfile.mkdtemp(prefix="elysian-hid-e2e-"))
    checks: dict[str, dict[str, Any]] = {}
    latencies_ms: dict[str, float] = {}
    frame_hashes: dict[str, str] = {}
    health: dict[str, Any] = {
        "failed_system_units": -1,
        "failed_user_units": -1,
        "coredumps": -1,
        "real_journal_errors": -1,
    }
    mode = "watch" if args.watch else "headless"
    desktop_user = args.desktop_user
    t_total = time.monotonic()

    try:
        decoy_img = work_root / "agents-decoy.raw"
        decoy_sha0 = lb.create_decoy_agents_image(
            qemu_bin=args.qemu_bin,
            qemu_img_bin=args.qemu_img_bin,
            swtpm_bin=args.swtpm_bin,
            ovmf_code=ovmf_code,
            ovmf_vars_template=ovmf_vars_tmpl,
            iso_path=iso_path,
            work_dir=work_root,
            out_img=decoy_img,
            enable_iommu=True,
        )

        ovmf_vars = work_root / "OVMF_VARS.fd"
        shutil.copyfile(ovmf_vars_tmpl, ovmf_vars)
        tgt0 = work_root / "target-nvme0.raw"
        tgt1 = work_root / "target-nvme1.raw"
        lb._create_sparse_raw(args.qemu_img_bin, tgt0, "16G")
        lb._create_sparse_raw(args.qemu_img_bin, tgt1, "16G")

        passphrase = secrets.token_urlsafe(18)
        user_pw = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(12))
        secrets_list = [passphrase, user_pw]

        swtpm = lb.SwtpmProc(args.swtpm_bin, work_root / "swtpm")
        try:
            swtpm.start()
            # Phase 1: Install branded KDE Plasma 6.8.4 into ephemeral encrypted rpool mirror.
            t0 = time.monotonic()
            live_qmp = work_root / "live-qmp.sock"
            live_argv = lb.build_cyrene_qemu_argv(
                qemu_bin=args.qemu_bin,
                ovmf_code=ovmf_code,
                ovmf_vars=ovmf_vars,
                tpm_sock=swtpm.sock_path,
                qmp_sock=live_qmp,
                tgt0=tgt0,
                tgt1=tgt1,
                decoy_agents=decoy_img,
                iso_path=iso_path,
                seed_squashfs=seed_path,
                enable_iommu=True,
            )
            live_con = lb.QemuConsole(live_argv, out_dir / "hid-live-serial.log", secrets_list)
            try:
                live_con.start()
                lb._wait_for_live_root(live_con, timeout_s=240.0, label="hid-live-boot")
                live_con.run_cmd(
                    f"umask 077; printf '%s\\n' '{passphrase}' > /run/ephemeral-pw",
                    timeout_s=30.0,
                    label="hid-pw-stage",
                )
                live_con.run_cmd(lb._install_script_for_cycle(), timeout_s=600.0, label="hid-install")
                live_con.poweroff_and_wait()
            finally:
                live_con.poweroff_and_wait(timeout_s=10.0)
            latencies_ms["install_phase"] = round((time.monotonic() - t0) * 1000.0, 1)

            # Phase 2: Cold reboot into installed KDE Plasma 6.8.4 (with optional --watch display).
            swtpm.stop()
            swtpm.start()
            boot_qmp = work_root / "boot-qmp.sock"
            boot_argv = _apply_display_override(
                lb.build_cyrene_qemu_argv(
                    qemu_bin=args.qemu_bin,
                    ovmf_code=ovmf_code,
                    ovmf_vars=ovmf_vars,
                    tpm_sock=swtpm.sock_path,
                    qmp_sock=boot_qmp,
                    tgt0=tgt0,
                    tgt1=tgt1,
                    decoy_agents=decoy_img,
                    iso_path=None,
                    seed_squashfs=None,
                    mem_mib=6144,
                    enable_iommu=True,
                ),
                args.watch,
            )
            boot_con = lb.QemuConsole(boot_argv, out_dir / "hid-installed-serial.log", secrets_list)
            try:
                t_boot = time.monotonic()
                boot_con.start()
                boot_con.wait_for(lb.RPOOL_PASSPHRASE_RE, timeout_s=240.0, label="hid-passphrase")
                boot_con.send_line(passphrase)
                mark = boot_con.mark()
                matched = boot_con.wait_for(
                    rf"(?:elysian-(?:cyrene|kde)-vm login:|{lb.INSTALLED_PROMPT_RE})",
                    offset=mark,
                    timeout_s=240.0,
                    label="hid-boot-login",
                )
                if "login:" in matched:
                    boot_con.send_line("root")
                    boot_con.wait_for(lb.INSTALLED_PROMPT_RE, timeout_s=60.0, label="hid-root-shell")

                # Wait for SDDM greeter Qt6 binary and set ephemeral password.
                boot_con.run_cmd(
                    f"""set -euo pipefail
for i in $(seq 1 60); do
  if pgrep -f 'bin/sddm-greeter-qt6' >/dev/null; then
    break
  fi
  sleep 2
done
pgrep -f 'bin/sddm-greeter-qt6' >/dev/null
sleep 8
printf '%s:%s\\n' '{desktop_user}' '{user_pw}' | chpasswd
echo "HID_SDDM_READY"
""",
                    timeout_s=180.0,
                    label="hid-sddm-ready",
                )
                sddm_shot = _wait_and_capture(boot_qmp, out_dir, "hid-01-sddm-login", min_bytes=100_000, retries=8)
                frame_hashes["hid-01-sddm-login"] = sddm_shot["sha256"]
                latencies_ms["sddm_ready"] = round((time.monotonic() - t_boot) * 1000.0, 1)

                # Drive SDDM login strictly via QMP input-send-event (USB HID tablet + keyboard).
                t_login = time.monotonic()
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    # Click password input inside left-shifted SDDM card (~x=286, y=455 on 1280x800).
                    qmp.click("left", x=286, y=455, width=1280, height=800, hold_time_ms=60)
                    time.sleep(0.25)
                    qmp.type_text(user_pw, press_enter=True, hold_time_ms=30, delay_ms=35)

                wsock_out = boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
for i in $(seq 1 60); do
  WSOCK=$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' 2>/dev/null | sort | head -n 1 || true)
  if [ -n "$WSOCK" ] && pgrep -u {desktop_user} -f plasmashell >/dev/null; then
    break
  fi
  sleep 2
done
sleep 6
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
test -n "$WSOCK"
runuser -u {desktop_user} -- env WAYLAND_DISPLAY="$WSOCK" XDG_RUNTIME_DIR="/run/user/$UID_E" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" elysian-apply-wallpaper || true
sleep 3
echo "WSOCK=$WSOCK"
""",
                    timeout_s=180.0,
                    label="hid-desktop-ready",
                )
                wsock_m = re.search(r"WSOCK=(wayland-\d+)", wsock_out)
                wsock = wsock_m.group(1) if wsock_m else "wayland-1"
                latencies_ms["sddm_hid_login"] = round((time.monotonic() - t_login) * 1000.0, 1)
                checks["sddm_hid_login"] = {
                    "status": "pass",
                    "detail": f"USB HID input-send-event click+type logged into Plasma Wayland ({wsock})",
                }
                desk_shot = _wait_and_capture(boot_qmp, out_dir, "hid-02-desktop", min_bytes=50_000, retries=3)
                frame_hashes["hid-02-desktop"] = desk_shot["sha256"]

                # Step 3: Konsole launch + real USB HID typing + clipboard round-trip.
                t_kon = time.monotonic()
                hid_token = f"ELYSIAN_HID_{secrets.token_hex(4)}"
                boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
rm -f /tmp/hid_typed.txt /tmp/hid_paste.txt
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit=elysian-hid-konsole -- "$(command -v konsole)" >/dev/null 2>&1 || true
sleep 4
echo "KONSOLE_UP"
""",
                    timeout_s=60.0,
                    label="hid-konsole-launch",
                )
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    qmp.click("left", x=640, y=400, width=1280, height=800, hold_time_ms=50)
                    time.sleep(0.3)
                    qmp.type_text(f"echo {hid_token} > /tmp/hid_typed.txt", press_enter=True, hold_time_ms=25, delay_ms=25)
                    time.sleep(0.6)
                    # Print token and test clipboard round-trip (wl-copy/wl-paste if present, else Konsole Ctrl+Shift+C/V).
                    qmp.type_text(
                        f"if command -v wl-copy >/dev/null; then printf '%s' '{hid_token}' | wl-copy && wl-paste > /tmp/hid_paste.txt; fi",
                        press_enter=True,
                        hold_time_ms=20,
                        delay_ms=20,
                    )
                    time.sleep(0.5)
                    # Always exercise Konsole USB HID drag-select + Ctrl+Shift+C / Ctrl+Shift+V too.
                    qmp.type_text(f"clear && echo {hid_token}", press_enter=True, hold_time_ms=20, delay_ms=20)
                    time.sleep(0.6)
                    qmp.drag(20, 120, 420, 120, steps=6, step_delay_ms=15)
                    time.sleep(0.2)
                    qmp.key_combo(["ctrl", "shift", "c"], hold_time_ms=40)
                    time.sleep(0.25)
                    qmp.type_text("printf '%s\\n' '", press_enter=False, hold_time_ms=20, delay_ms=20)
                    qmp.key_combo(["ctrl", "shift", "v"], hold_time_ms=40)
                    time.sleep(0.25)
                    qmp.type_text("' > /tmp/hid_paste_hid.txt", press_enter=True, hold_time_ms=20, delay_ms=20)
                    time.sleep(0.5)

                kon_shot = _wait_and_capture(boot_qmp, out_dir, "hid-03-konsole")
                frame_hashes["hid-03-konsole"] = kon_shot["sha256"]
                kon_check = boot_con.run_cmd(
                    f"""set -euo pipefail
TYPED=$(cat /tmp/hid_typed.txt 2>/dev/null || echo "")
PASTE_WL=$(cat /tmp/hid_paste.txt 2>/dev/null || echo "")
PASTE_HID=$(tr -d '\\r\\n' < /tmp/hid_paste_hid.txt 2>/dev/null || echo "")
HAS_WL=$(command -v wl-copy >/dev/null && echo yes || echo no)
echo "TYPED=$TYPED"
echo "HAS_WL=$HAS_WL"
echo "PASTE_WL=$PASTE_WL"
echo "PASTE_HID=$PASTE_HID"
""",
                    timeout_s=30.0,
                    label="hid-konsole-verify",
                )
                typed_ok = f"TYPED={hid_token}" in kon_check
                wl_ok = f"PASTE_WL={hid_token}" in kon_check
                hid_clip_ok = hid_token in kon_check.split("PASTE_HID=", 1)[-1]
                clip_ok = wl_ok or hid_clip_ok
                latencies_ms["konsole_hid_and_clipboard"] = round((time.monotonic() - t_kon) * 1000.0, 1)
                checks["konsole_hid_typing"] = {
                    "status": "pass" if typed_ok else "fail",
                    "detail": "USB HID input-send-event typed exact token into Konsole" if typed_ok else "typed token mismatch",
                }
                checks["clipboard_roundtrip"] = {
                    "status": "pass" if clip_ok else "fail",
                    "detail": (
                        f"wl_clipboard={wl_ok}, hid_ctrl_shift_cv={hid_clip_ok}"
                    ),
                }

                # Step 4: Dolphin file create / rename / delete via real USB HID shortcuts.
                t_dol = time.monotonic()
                dol_dir = f"/home/{desktop_user}/hid-dolphin-box"
                boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
rm -rf {dol_dir}
mkdir -p {dol_dir}
chown {desktop_user}:users {dol_dir}
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit=elysian-hid-dolphin -- "$(command -v dolphin)" "{dol_dir}" >/dev/null 2>&1 || true
sleep 5
echo "DOLPHIN_UP"
""",
                    timeout_s=60.0,
                    label="hid-dolphin-launch",
                )
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    # Click inside Dolphin's upper white icon-view area (avoiding bottom bar/links).
                    qmp.click("left", x=640, y=260, width=1280, height=800, hold_time_ms=50)
                    time.sleep(0.3)
                    # Ctrl+Shift+N (standard Dolphin Create Folder shortcut).
                    qmp.key_combo(["ctrl", "shift", "n"], hold_time_ms=50)
                    time.sleep(0.7)
                    qmp.type_text("hidfolder1", press_enter=True, hold_time_ms=25, delay_ms=25)
                    time.sleep(1.0)
                    qmp.scroll(-1, x=640, y=260, step_delay_ms=20)
                dol_created = boot_con.run_cmd(
                    f"ls -A {dol_dir} || true", timeout_s=20.0, label="hid-dolphin-check-create"
                )
                created_ok = "hidfolder1" in dol_created
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    # Select the sole item via Ctrl+A (avoids Dolphin 26.12 Space Selection Mode),
                    # rename via F2, then delete via Shift+Delete.
                    qmp.key_combo(["ctrl", "a"], hold_time_ms=40)
                    time.sleep(0.25)
                    qmp.key_combo(["f2"], hold_time_ms=50)
                    time.sleep(0.6)
                    qmp.key_combo(["ctrl", "a"], hold_time_ms=40)
                    qmp.type_text("hidfolder2", press_enter=True, hold_time_ms=25, delay_ms=25)
                    time.sleep(0.9)
                dol_shot = _wait_and_capture(boot_qmp, out_dir, "hid-04-dolphin")
                frame_hashes["hid-04-dolphin"] = dol_shot["sha256"]
                dol_renamed = boot_con.run_cmd(
                    f"ls -A {dol_dir} || true", timeout_s=20.0, label="hid-dolphin-check-rename"
                )
                renamed_ok = "hidfolder2" in dol_renamed
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    qmp.key_combo(["shift", "delete"], hold_time_ms=50)
                    time.sleep(0.7)
                    qmp.key_combo(["ret"], hold_time_ms=50)
                    time.sleep(0.9)
                dol_deleted = boot_con.run_cmd(
                    f"ls -A {dol_dir} || true", timeout_s=20.0, label="hid-dolphin-check-delete"
                )
                deleted_ok = "hidfolder2" not in dol_deleted and "hidfolder1" not in dol_deleted
                latencies_ms["dolphin_file_ops"] = round((time.monotonic() - t_dol) * 1000.0, 1)
                checks["dolphin_file_ops"] = {
                    "status": "pass" if (created_ok and renamed_ok and deleted_ok) else "fail",
                    "detail": f"create={created_ok} rename={renamed_ok} delete={deleted_ok}",
                }

                # Step 5: Kate create / edit / save via USB HID keyboard + Ctrl+S.
                t_kate = time.monotonic()
                kate_file = f"/home/{desktop_user}/hid-kate-note.txt"
                kate_text = f"Elysian HID Kate {secrets.token_hex(4)}"
                boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
rm -f {kate_file}
touch {kate_file}
chown {desktop_user}:users {kate_file}
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit=elysian-hid-kate -- "$(command -v kate)" "{kate_file}" >/dev/null 2>&1 || true
sleep 6
echo "KATE_UP"
""",
                    timeout_s=60.0,
                    label="hid-kate-launch",
                )
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    qmp.click("left", x=640, y=420, width=1280, height=800, hold_time_ms=50)
                    time.sleep(0.3)
                    qmp.type_text(kate_text, press_enter=True, hold_time_ms=25, delay_ms=25)
                    time.sleep(0.4)
                    qmp.key_combo(["ctrl", "s"], hold_time_ms=50)
                    time.sleep(1.0)
                kate_shot = _wait_and_capture(boot_qmp, out_dir, "hid-05-kate")
                frame_hashes["hid-05-kate"] = kate_shot["sha256"]
                kate_out = boot_con.run_cmd(f"cat {kate_file} || true", timeout_s=20.0, label="hid-kate-verify")
                kate_ok = kate_text in kate_out
                latencies_ms["kate_edit_save"] = round((time.monotonic() - t_kate) * 1000.0, 1)
                checks["kate_edit_save"] = {
                    "status": "pass" if kate_ok else "fail",
                    "detail": "Kate saved exact HID-typed text via Ctrl+S" if kate_ok else "Kate file content mismatch",
                }

                # Step 6: System Settings & KInfoCenter smoke + HID interaction.
                t_apps = time.monotonic()
                apps_out = boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit=elysian-hid-settings -- "$(command -v systemsettings)" >/dev/null 2>&1 || true
sleep 5
echo "SETTINGS_UP"
""",
                    timeout_s=60.0,
                    label="hid-settings-launch",
                )
                with QmpClient(str(boot_qmp), timeout_sec=15.0) as qmp:
                    qmp.move_abs(640, 400)
                    qmp.scroll(-2, x=640, y=400, step_delay_ms=25)
                set_shot = _wait_and_capture(boot_qmp, out_dir, "hid-06-systemsettings")
                frame_hashes["hid-06-systemsettings"] = set_shot["sha256"]

                boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
systemd-run --user -M {desktop_user}@ \\
  --setenv=WAYLAND_DISPLAY="{wsock}" --setenv=QT_QPA_PLATFORM=wayland \\
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \\
  --unit=elysian-hid-info -- "$(command -v kinfocenter)" >/dev/null 2>&1 || true
sleep 5
echo "INFO_UP"
""",
                    timeout_s=60.0,
                    label="hid-info-launch",
                )
                info_shot = _wait_and_capture(boot_qmp, out_dir, "hid-07-kinfocenter")
                frame_hashes["hid-07-kinfocenter"] = info_shot["sha256"]
                alive_out = boot_con.run_cmd(
                    f"""set -euo pipefail
SET_OK=$(pgrep -u {desktop_user} -f systemsettings >/dev/null && echo yes || echo no)
INFO_OK=$(pgrep -u {desktop_user} -f kinfocenter >/dev/null && echo yes || echo no)
echo "SET_OK=$SET_OK INFO_OK=$INFO_OK"
""",
                    timeout_s=20.0,
                    label="hid-apps-alive",
                )
                latencies_ms["settings_and_infocenter"] = round((time.monotonic() - t_apps) * 1000.0, 1)
                set_ok = "SET_OK=yes" in alive_out
                info_ok = "INFO_OK=yes" in alive_out
                checks["systemsettings_alive"] = {"status": "pass" if set_ok else "fail", "detail": f"systemsettings alive={set_ok}"}
                checks["kinfocenter_alive"] = {"status": "pass" if info_ok else "fail", "detail": f"kinfocenter alive={info_ok}"}

                # Step 7: Full KDE health audit (0 failed units, 0 coredumps, 0 real journal errors).
                dtok = secrets.token_hex(4)
                kde_raw = boot_con.run_cmd(
                    f"""set -euo pipefail
python3 -B /root/kde_desktop_probe.py --user {desktop_user} --wayland-socket "{wsock}" --launch-app konsole > /tmp/hid_kde.json || true
printf '\\n__KDE_BEGIN_{dtok}__\\n'
cat /tmp/hid_kde.json
printf '\\n__KDE_END_{dtok}__\\n'
""",
                    timeout_s=90.0,
                    label="hid-kde-audit",
                )
                kde_rep = _extract_marked_json(kde_raw, f"__KDE_BEGIN_{dtok}__", f"__KDE_END_{dtok}__")
                by_name = {c["name"]: c for c in kde_rep.get("checks", []) if isinstance(c, dict)}
                health = {
                    "failed_system_units": by_name.get("failed_system_units", {}).get("data", {}).get("failed_count", -1),
                    "failed_user_units": by_name.get("failed_user_units", {}).get("data", {}).get("failed_count", -1),
                    "coredumps": by_name.get("coredumps", {}).get("data", {}).get("coredump_count", -1),
                    "real_journal_errors": by_name.get("journal_errors", {}).get("data", {}).get("real_error_count", -1),
                    "benign_dbus_duplicates": by_name.get("journal_errors", {}).get("data", {}).get("benign_dbus_duplicate_count", 0),
                }
                kde_ok = kde_rep.get("overall", {}).get("verdict") == "pass" and not validate_kde_probe_report(kde_rep)
                checks["kde_health_audit"] = {
                    "status": "pass" if kde_ok else "fail",
                    "detail": (
                        f"failed_sys={health['failed_system_units']} failed_usr={health['failed_user_units']} "
                        f"coredumps={health['coredumps']} real_errs={health['real_journal_errors']}"
                    ),
                }
                boot_con.poweroff_and_wait()
            finally:
                boot_con.poweroff_and_wait(timeout_s=10.0)
        finally:
            swtpm.stop()

        decoy_sha1 = lb.sha256_file(decoy_img)
        anti_clobber_ok = decoy_sha1 == decoy_sha0
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    latencies_ms["total_suite"] = round((time.monotonic() - t_total) * 1000.0, 1)
    all_ok = (
        anti_clobber_ok
        and all(c.get("status") == "pass" for c in checks.values())
        and all(health.get(k) == 0 for k in ("failed_system_units", "failed_user_units", "coredumps", "real_journal_errors"))
    )
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": mode,
        "watch_spec": args.watch,
        "anti_clobber_ok": anti_clobber_ok,
        "checks": checks,
        "latencies_ms": latencies_ms,
        "frame_hashes": frame_hashes,
        "health": health,
        "overall": {"verdict": "pass" if all_ok else "fail", "exit_code": 0 if all_ok else 1},
    }
    (out_dir / "hid-e2e-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_lines = [
        f"# Elysian Realm USB HID Desktop-App E2E Report (`mode={mode}`)",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Overall:** **{report['overall']['verdict'].upper()}** (`{latencies_ms['total_suite'] / 1000.0:.1f}s`)",
        f"- **Anti-clobber:** `{anti_clobber_ok}`",
        f"- **Health:** `failed_sys={health['failed_system_units']}`, `failed_usr={health['failed_user_units']}`, `coredumps={health['coredumps']}`, `real_journal_errors={health['real_journal_errors']}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for name in EXPECTED_CHECKS:
        c = checks.get(name, {"status": "missing", "detail": ""})
        md_lines.append(f"| `{name}` | `{c['status']}` | {c['detail']} |")
    (out_dir / "hid-e2e-summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print("\n".join(md_lines), flush=True)
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    mode_grp = p.add_mutually_exclusive_group()
    mode_grp.add_argument("--headless", action="store_true", help="Run headless without live display window (CI default)")
    mode_grp.add_argument(
        "--watch",
        default=None,
        help="Enable live local preview display (e.g. vnc=127.0.0.1:1 or spice=5930)",
    )
    p.add_argument("--iso", required=True)
    p.add_argument("--seed-squashfs", required=True)
    p.add_argument("--ovmf-code", required=True)
    p.add_argument("--ovmf-vars", required=True)
    p.add_argument("--qemu-bin", required=True)
    p.add_argument("--qemu-img-bin", required=True)
    p.add_argument("--swtpm-bin", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--desktop-user", default="elysian")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = run_hid_suite(args)
    except (SafetyError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return int(report["overall"]["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
