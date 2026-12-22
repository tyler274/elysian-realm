#!/usr/bin/env python3
"""Repeatable N-cycle LiveUSB -> Encrypted ZFS Mirror Install -> ISO Eject ->
Cold Reboot -> Emulated Cyrene Hardware Probe orchestrator (DAB-457 / DAB-632).

Strictly ephemeral and fail-closed:
  - Uses only file-backed virtual disks under a validated `/tmp` workspace.
  - Never touches host block devices, live ZFS pools, `/boot`, `/var/lib/sbctl`,
    SSH keys, or protected source checkouts.
  - Pre-seeds a real synthetic OpenZFS `agents` decoy NVMe image inside an
    ephemeral KVM guest (zero host `/dev/zfs` interaction) and asserts
    bit-for-bit SHA-256 invariance before and after every install+reboot cycle.
  - Uses an ephemeral random per-cycle passphrase (never logged, redacted from
    captured serial transcripts, never written to ESP or disk).
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from elysian_cyrene_vm_e2e_soak import (  # noqa: E402
    SafetyError,
    validate_ephemeral_path,
)
from guest_hw_probe import validate_probe_report  # noqa: E402
from kde_desktop_probe import validate_kde_probe_report  # noqa: E402
from qmp_helper import QmpClient, QmpError, ppm_to_png, validate_ppm_file  # noqa: E402

SCHEMA_VERSION = "elysian-cyrene-live-bringup/v1"
STEP_DONE_MARKER = "__ELYSIAN_STEP_DONE__"
DECOY_SERIAL = "ELYSIAN-DECOY-AGENTS"
TGT0_SERIAL = "ELYSIAN-TGT-0"
TGT1_SERIAL = "ELYSIAN-TGT-1"
SEED_SERIAL = "ELYSIAN-SEED"
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r")
LIVE_PROMPT_RE = r"(?:nixos|root)@elysian-live[^\n]*[\$#]"
ROOT_LIVE_PROMPT_RE = r"root@elysian-live[^\n]*#"
INSTALLED_PROMPT_RE = r"root@elysian-(?:cyrene|kde)-vm[^\n]*#"
RPOOL_PASSPHRASE_RE = r"(?:[Pp]assphrase|[Pp]assword|[Kk]ey)\s+for\s+['\"]?rpool|Enter\s+(?:key|passphrase|password)"


class BringupError(RuntimeError):
    """Raised when a live VM bring-up phase fails."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def redact(text: str, secrets_list: list[str]) -> str:
    out = text
    for sec in secrets_list:
        if sec:
            out = out.replace(sec, "<REDACTED>")
    return out


class SwtpmProc:
    """Managed ephemeral swtpm TPM2 socket emulator."""

    def __init__(self, swtpm_bin: str, state_dir: Path) -> None:
        self.swtpm_bin = swtpm_bin
        self.state_dir = state_dir
        self.sock_path = state_dir / "swtpm-sock"
        self.log_path = state_dir / "swtpm.log"
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self, timeout_s: float = 15.0) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            self.sock_path.unlink()
        log_fh = self.log_path.open("wb")
        self.proc = subprocess.Popen(
            [
                self.swtpm_bin,
                "socket",
                "--tpm2",
                "--tpmstate",
                f"dir={self.state_dir}",
                "--ctrl",
                f"type=unixio,path={self.sock_path}",
                "--log",
                "level=0",
            ],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        log_fh.close()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.sock_path.exists():
                return
            if self.proc.poll() is not None:
                err = self.log_path.read_text(encoding="utf-8", errors="replace")
                raise BringupError(f"swtpm exited early (rc={self.proc.returncode}): {err}")
            time.sleep(0.05)
        self.stop()
        raise BringupError(f"timed out waiting for swtpm socket {self.sock_path}")

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        self.proc = None


class QemuConsole:
    """Interactive QEMU process wrapper reading serial over a background pipe."""

    def __init__(self, argv: list[str], serial_log: Path, secrets_to_redact: list[str]) -> None:
        self.argv = argv
        self.serial_log = serial_log
        self.secrets = secrets_to_redact
        self.proc: subprocess.Popen[bytes] | None = None
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._reader: threading.Thread | None = None
        self._closed = False

    def start(self) -> None:
        self.serial_log.parent.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            self.argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        pending = ""
        with self.serial_log.open("wb") as log_fh:
            while True:
                chunk = self.proc.stdout.read(4096)
                if not chunk:
                    break
                # Buffer by line so byte-at-a-time PTY echoes of secrets are
                # always redacted before reaching disk.
                pending += chunk.decode("utf-8", errors="replace")
                while "\n" in pending:
                    line, pending = pending.split("\n", 1)
                    safe_line = redact(line + "\n", self.secrets)
                    log_fh.write(safe_line.encode("utf-8", errors="replace"))
                log_fh.flush()
                with self._cond:
                    self._buf.extend(chunk)
                    self._cond.notify_all()
            if pending:
                safe_tail = redact(pending, self.secrets)
                log_fh.write(safe_tail.encode("utf-8", errors="replace"))
                log_fh.flush()
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def mark(self) -> int:
        with self._lock:
            return len(self._buf)

    def text_since(self, offset: int) -> str:
        with self._lock:
            raw = bytes(self._buf[offset:])
        return ANSI_RE.sub("", raw.decode("utf-8", errors="replace"))

    def wait_for(self, pattern: str, *, offset: int = 0, timeout_s: float = 180.0, label: str = "wait") -> str:
        rx = re.compile(pattern, re.MULTILINE)
        deadline = time.monotonic() + timeout_s
        while True:
            with self._cond:
                text = ANSI_RE.sub("", bytes(self._buf[offset:]).decode("utf-8", errors="replace"))
                if rx.search(text):
                    return text
                if self._closed:
                    tail = redact(text[-1500:], self.secrets)
                    rc = self.proc.poll() if self.proc else None
                    raise BringupError(
                        f"{label}: QEMU exited (rc={rc}) before matching {pattern!r}. Tail:\n{tail}"
                    )
                rem = deadline - time.monotonic()
                if rem <= 0:
                    tail = redact(text[-1500:], self.secrets)
                    raise BringupError(
                        f"{label}: timed out after {timeout_s:.1f}s waiting for {pattern!r}. Tail:\n{tail}"
                    )
                self._cond.wait(timeout=min(rem, 0.5))

    def send_line(self, line: str) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise BringupError("QEMU stdin is not open")
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def run_cmd(self, script: str, *, timeout_s: float = 180.0, label: str = "cmd") -> str:
        """Send a shell block ending with an unambiguous status marker."""
        start = self.mark()
        tag = f"{STEP_DONE_MARKER}_{secrets.token_hex(4)}"
        payload = f"(\n{script}\n); __rc=$?; printf '\\n%s%s=%s\\n' '__ELYSIAN_' 'STEP_DONE_{tag.rsplit('_', 1)[1]}__' \"$__rc\""
        actual_tag = f"__ELYSIAN_STEP_DONE_{tag.rsplit('_', 1)[1]}__"
        self.send_line(payload)
        out = self.wait_for(rf"^{re.escape(actual_tag)}=(\d+)$", offset=start, timeout_s=timeout_s, label=label)
        m = re.search(rf"^{re.escape(actual_tag)}=(\d+)$", out, re.MULTILINE)
        assert m is not None
        rc = int(m.group(1))
        if rc != 0:
            raise BringupError(
                f"{label}: guest command exited rc={rc}. Output:\n{redact(out[-2500:], self.secrets)}"
            )
        return out

    def poweroff_and_wait(self, timeout_s: float = 60.0) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            try:
                self.send_line("sync; poweroff -f || poweroff")
            except OSError:
                pass
            try:
                self.proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5.0)
        if self._reader is not None:
            self._reader.join(timeout=3.0)


# Unconditionally blocked USB vendor IDs (Linux Foundation root hubs).
BLOCKED_USB_VENDORS = frozenset({"1d6b"})
_USB_VIDPID_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{4}):(?:0x)?([0-9a-fA-F]{4})\s*$")


def normalize_usb_vidpid(raw: str) -> str:
    """Validate and normalize a USB `VID:PID` string to lowercase `xxxx:yyyy`."""
    m = _USB_VIDPID_RE.fullmatch(raw)
    if not m:
        raise SafetyError(f"invalid USB VID:PID syntax: {raw!r} (expected XXXX:YYYY)")
    return f"{m.group(1).lower()}:{m.group(2).lower()}"


def _base_disk_name(dev_name: str) -> str:
    if re.fullmatch(r"nvme\d+n\d+p\d+", dev_name):
        return dev_name.rsplit("p", 1)[0]
    m = re.fullmatch(r"(sd[a-z]+)\d+", dev_name)
    if m:
        return m.group(1)
    return dev_name


def _read_sysfs_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _default_mounted_devs() -> set[str]:
    mounted: set[str] = set()
    try:
        lines = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return mounted
    for line in lines:
        parts = line.split()
        if parts and parts[0].startswith("/dev/"):
            mounted.add(parts[0])
            mounted.add(os.path.realpath(parts[0]))
    return mounted


def _default_zfs_members() -> set[str]:
    try:
        proc = subprocess.run(["zpool", "status", "-P"], capture_output=True, text=True, timeout=10.0, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return set()
    if proc.returncode != 0:
        return set()
    members: set[str] = set()
    for token in re.findall(r"/dev/\S+", proc.stdout):
        members.add(token)
        if os.path.exists(token):
            members.add(os.path.realpath(token))
    return members


def _default_usb_msd_backing_devs(sysfs_dir: str) -> list[str]:
    """Read-only lookup of `/dev/sd*` block devices under a USB sysfs node."""
    devs: list[str] = []
    pattern = os.path.join(sysfs_dir, "*", "host*", "target*", "*", "block", "*")
    for block_entry in glob.glob(pattern):
        name = os.path.basename(block_entry)
        devs.append(f"/dev/{name}")
        for part in glob.glob(os.path.join(block_entry, f"{name}*")):
            pname = os.path.basename(part)
            if pname != name and re.fullmatch(rf"{re.escape(name)}\d+", pname):
                devs.append(f"/dev/{pname}")
    return sorted(set(devs))


def _scan_usb_sysfs(sysfs_root: str = "/sys/bus/usb/devices") -> list[dict[str, Any]]:
    """Read-only scan of USB sysfs metadata; never opens `/dev/bus/usb/*`."""
    entries: list[dict[str, Any]] = []
    if not os.path.isdir(sysfs_root):
        return entries
    for name in sorted(os.listdir(sysfs_root)):
        d = Path(sysfs_root) / name
        vid = _read_sysfs_text(d / "idVendor").lower()
        pid = _read_sysfs_text(d / "idProduct").lower()
        if not (re.fullmatch(r"[0-9a-f]{4}", vid) and re.fullmatch(r"[0-9a-f]{4}", pid)):
            continue
        dev_class = _read_sysfs_text(d / "bDeviceClass").lower()
        ifaces: list[tuple[str, str, str]] = []
        for child in sorted(d.glob(f"{name}:*")):
            if child.is_dir():
                ifaces.append(
                    (
                        _read_sysfs_text(child / "bInterfaceClass").lower(),
                        _read_sysfs_text(child / "bInterfaceSubClass").lower(),
                        _read_sysfs_text(child / "bInterfaceProtocol").lower(),
                    )
                )
        entries.append(
            {
                "vidpid": f"{vid}:{pid}",
                "device_class": dev_class,
                "interfaces": ifaces,
                "sysfs_dir": str(d),
            }
        )
    return entries


def validate_usb_passthrough(
    raw_vidpids: list[str],
    *,
    blocked_vidpids: list[str] | None = None,
    allow_hid: bool = False,
    usb_devices: list[dict[str, Any]] | None = None,
    mounted_devs: set[str] | None = None,
    zfs_members: set[str] | None = None,
    msd_backing_fn: Callable[[str], list[str]] = _default_usb_msd_backing_devs,
) -> list[str]:
    """Fail-closed validation for opt-in QEMU `usb-host` passthrough VID:PIDs.

    Never opens, resets, or detaches any host USB device. Unconditionally refuses:
      - malformed VID:PID strings
      - Linux Foundation root hubs (`1d6b:*`) and USB hub class (`09`)
      - caller-supplied `--usb-block VID:PID` entries
      - USB mass-storage devices (`08`) backing mounted partitions or ZFS members
      - USB HID boot keyboards/mice (`03/01/01` and `03/01/02`) unless `allow_hid=True`
    """
    blocked_set = {normalize_usb_vidpid(b) for b in (blocked_vidpids or [])}
    dedup: list[str] = []
    seen: set[str] = set()
    for raw in raw_vidpids:
        vp = normalize_usb_vidpid(raw)
        if vp not in seen:
            seen.add(vp)
            dedup.append(vp)
    if not dedup:
        return []

    devices = _scan_usb_sysfs() if usb_devices is None else usb_devices
    mounts = _default_mounted_devs() if mounted_devs is None else mounted_devs
    zfs = _default_zfs_members() if zfs_members is None else zfs_members
    mounted_bases = {_base_disk_name(os.path.basename(m)) for m in mounts if m.startswith("/dev/")}
    zfs_bases = {_base_disk_name(os.path.basename(z)) for z in zfs if z.startswith("/dev/")}

    for vp in dedup:
        vid, _pid = vp.split(":", 1)
        if vid in BLOCKED_USB_VENDORS:
            raise SafetyError(f"refused USB root hub {vp} (vendor {vid} is unconditionally blocked)")
        if vp in blocked_set:
            raise SafetyError(f"refused blocked USB device {vp}")
        for info in (d for d in devices if d.get("vidpid") == vp):
            if info.get("device_class") == "09":
                raise SafetyError(f"refused USB hub device {vp} (bDeviceClass=09)")
            ifaces = info.get("interfaces") or []
            for icls, isub, iproto in ifaces:
                if icls == "09":
                    raise SafetyError(f"refused USB hub interface on {vp} (bInterfaceClass=09)")
                if icls == "03" and isub == "01" and iproto in ("01", "02") and not allow_hid:
                    raise SafetyError(
                        f"refused USB HID keyboard/mouse {vp} (bInterfaceClass=03/{isub}/{iproto}); "
                        "pass --allow-hid only if intended"
                    )
            is_msd = any(icls == "08" for icls, _, _ in ifaces)
            sysfs_dir = str(info.get("sysfs_dir", ""))
            backing = msd_backing_fn(sysfs_dir) if (is_msd or sysfs_dir) else []
            for blk in backing:
                bname = _base_disk_name(os.path.basename(blk))
                if blk in mounts or bname in mounted_bases:
                    raise SafetyError(f"refused USB storage device {vp}: backs mounted device {blk}")
                if blk in zfs or bname in zfs_bases:
                    raise SafetyError(f"refused USB storage device {vp}: backs ZFS member {blk}")
    return dedup


def build_cyrene_qemu_argv(
    *,
    qemu_bin: str,
    ovmf_code: Path,
    ovmf_vars: Path,
    tpm_sock: Path,
    qmp_sock: Path,
    tgt0: Path | None,
    tgt1: Path | None,
    decoy_agents: Path | None,
    iso_path: Path | None,
    seed_squashfs: Path | None,
    mem_mib: int = 4096,
    vcpus: int = 4,
    enable_iommu: bool = True,
    dual_head: bool = False,
    usb_passthrough: list[str] | None = None,
) -> list[str]:
    """Construct QEMU q35 + KVM + OVMF + swtpm + Cyrene-profile device argv."""
    machine = "q35,accel=kvm,smm=on" + (",kernel-irqchip=split" if enable_iommu else "")
    gpu_dev = (
        "virtio-gpu-pci,id=gpu0,max_outputs=2,xres=1280,yres=800,max_hostmem=1073741824"
        if dual_head
        else "virtio-gpu-pci"
    )
    argv = [
        qemu_bin,
        "-machine",
        machine,
        "-cpu",
        "host",
        "-m",
        str(mem_mib),
        "-smp",
        str(vcpus),
        "-display",
        "none",
        "-no-reboot",
        "-serial",
        "stdio",
        "-qmp",
        f"unix:{qmp_sock},server=on,wait=off",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        "tpm-tis,tpmdev=tpm0",
        "-vga",
        "none",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars}",
        "-device",
        gpu_dev,
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        "usb-kbd,bus=xhci.0",
        "-device",
        "usb-tablet,bus=xhci.0",
        "-netdev",
        "user,id=net0,restrict=on",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-device",
        "ich9-intel-hda",
        "-device",
        "hda-duplex",
    ]
    if enable_iommu:
        argv.extend(["-device", "intel-iommu,intremap=on,device-iotlb=on"])
    if tgt0 is not None:
        argv.extend(
            [
                "-drive",
                f"id=nvme0,if=none,format=raw,file={tgt0}",
                "-device",
                f"nvme,serial={TGT0_SERIAL},drive=nvme0",
            ]
        )
    if tgt1 is not None:
        argv.extend(
            [
                "-drive",
                f"id=nvme1,if=none,format=raw,file={tgt1}",
                "-device",
                f"nvme,serial={TGT1_SERIAL},drive=nvme1",
            ]
        )
    if decoy_agents is not None:
        argv.extend(
            [
                "-drive",
                f"id=nvme2,if=none,format=raw,file={decoy_agents}",
                "-device",
                f"nvme,serial={DECOY_SERIAL},drive=nvme2",
            ]
        )
    if seed_squashfs is not None:
        argv.extend(
            [
                "-drive",
                f"id=seed0,if=none,format=raw,readonly=on,file={seed_squashfs}",
                "-device",
                f"virtio-blk-pci,serial={SEED_SERIAL},drive=seed0",
            ]
        )
    for raw_vp in usb_passthrough or []:
        vp = normalize_usb_vidpid(raw_vp)
        vid, pid = vp.split(":", 1)
        if vid in BLOCKED_USB_VENDORS:
            raise SafetyError(f"refused USB root hub {vp} in QEMU argv builder")
        argv.extend(["-device", f"usb-host,bus=xhci.0,vendorid=0x{vid},productid=0x{pid}"])
    if iso_path is not None:
        argv.extend(["-cdrom", str(iso_path), "-boot", "order=d,menu=off"])
    else:
        argv.extend(["-boot", "order=c,menu=off"])
    return argv


def type_text_via_qmp(qmp_sock: Path, text: str, *, press_enter: bool = True, delay_s: float = 0.08) -> None:
    """Type lowercase alphanumeric text into the guest console via QMP `send-key`."""
    with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
        for ch in text:
            if ch.islower() or ch.isdigit():
                qcode = ch
            elif ch == "-":
                qcode = "minus"
            elif ch == " ":
                qcode = "spc"
            else:
                raise BringupError(f"unsupported character for QMP send-key: {ch!r}")
            qmp.send_key([qcode], hold_time_ms=40)
            time.sleep(delay_s)
        if press_enter:
            qmp.send_key(["ret"], hold_time_ms=60)


def capture_screenshot(
    qmp_sock: Path,
    out_dir: Path,
    stem: str,
    *,
    device: str | None = None,
    head: int | None = None,
) -> dict[str, Any]:
    ppm_path = out_dir / f"{stem}.ppm"
    png_path = out_dir / f"{stem}.png"
    with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
        qmp.screendump(str(ppm_path), device=device, head=head)
    ppm_info = validate_ppm_file(ppm_path)
    png_info = ppm_to_png(ppm_path, png_path)
    ppm_path.unlink(missing_ok=True)
    return {
        "png": str(png_path),
        "width": ppm_info["width"],
        "height": ppm_info["height"],
        "non_blank": ppm_info["non_blank"],
        "sha256": png_info["sha256"],
        "bytes": png_info["bytes"],
    }


def _create_sparse_raw(qemu_img_bin: str, path: Path, size: str) -> None:
    subprocess.run([qemu_img_bin, "create", "-f", "raw", str(path), size], check=True, capture_output=True)


def _wait_for_live_root(console: QemuConsole, *, label: str, timeout_s: float = 240.0) -> None:
    """Wait for the LiveUSB shell prompt and escalate to root if auto-logged in as nixos."""
    start = console.mark()
    matched = console.wait_for(LIVE_PROMPT_RE, offset=start, timeout_s=timeout_s, label=label)
    if re.search(ROOT_LIVE_PROMPT_RE, matched, re.MULTILINE):
        return
    # NixOS live ISOs auto-login as passwordless-sudo `nixos`.
    sudo_mark = console.mark()
    console.send_line("sudo -i")
    console.wait_for(ROOT_LIVE_PROMPT_RE, offset=sudo_mark, timeout_s=30.0, label=f"{label}-sudo")


def _extract_marked_json(text: str, begin: str, end: str) -> dict[str, Any]:
    """Extract JSON enclosed between dedicated begin/end marker lines."""
    pat = re.compile(rf"^{re.escape(begin)}\n([\s\S]*?)\n{re.escape(end)}$", re.MULTILINE)
    m = pat.search(text)
    if not m:
        raise BringupError(f"could not locate JSON between {begin} and {end} in serial output")
    return json.loads(m.group(1))


def create_decoy_agents_image(
    *,
    qemu_bin: str,
    qemu_img_bin: str,
    swtpm_bin: str,
    ovmf_code: Path,
    ovmf_vars_template: Path,
    iso_path: Path,
    work_dir: Path,
    out_img: Path,
    enable_iommu: bool,
) -> str:
    """Create a real synthetic OpenZFS `agents` decoy NVMe image inside an ephemeral VM."""
    _create_sparse_raw(qemu_img_bin, out_img, "512M")
    ovmf_vars = work_dir / "seed-OVMF_VARS.fd"
    shutil.copyfile(ovmf_vars_template, ovmf_vars)
    swtpm = SwtpmProc(swtpm_bin, work_dir / "seed-swtpm")
    swtpm.start()
    qmp_sock = work_dir / "seed-qmp.sock"
    argv = build_cyrene_qemu_argv(
        qemu_bin=qemu_bin,
        ovmf_code=ovmf_code,
        ovmf_vars=ovmf_vars,
        tpm_sock=swtpm.sock_path,
        qmp_sock=qmp_sock,
        tgt0=None,
        tgt1=None,
        decoy_agents=out_img,
        iso_path=iso_path,
        seed_squashfs=None,
        mem_mib=2048,
        vcpus=2,
        enable_iommu=enable_iommu,
    )
    console = QemuConsole(argv, work_dir / "seed-serial.log", [])
    try:
        console.start()
        _wait_for_live_root(console, timeout_s=240.0, label="decoy-boot")
        console.run_cmd(
            f"""set -euo pipefail
udevadm settle || true
sleep 2
DECOY=$(readlink -f /dev/disk/by-id/nvme-*{DECOY_SERIAL}* | head -n 1)
test -b "$DECOY"
zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -m none agents "$DECOY"
zfs create -o mountpoint=/tmp/agents-canary agents/data
echo "ELYSIAN-DECOY-AGENTS-CANARY-DO-NOT-CLOBBER" > /tmp/agents-canary/canary.txt
zfs unmount agents/data
zpool sync agents
zpool export agents
""",
            timeout_s=120.0,
            label="decoy-zfs-create",
        )
        console.poweroff_and_wait()
    finally:
        console.poweroff_and_wait(timeout_s=10.0)
        swtpm.stop()
    return sha256_file(out_img)


def _install_script_for_cycle(extra_kernel_params: str = "") -> str:
    extra_suffix = f" {extra_kernel_params.strip()}" if extra_kernel_params.strip() else ""
    return f"""set -euo pipefail
udevadm settle || true
sleep 2
TGT0=$(readlink -f /dev/disk/by-id/nvme-*{TGT0_SERIAL}* | grep -v -- '-part' | head -n 1)
TGT1=$(readlink -f /dev/disk/by-id/nvme-*{TGT1_SERIAL}* | grep -v -- '-part' | head -n 1)
DECOY=$(readlink -f /dev/disk/by-id/nvme-*{DECOY_SERIAL}* | grep -v -- '-part' | head -n 1)
SEED=$(readlink -f /dev/disk/by-id/virtio-*{SEED_SERIAL}* | head -n 1)
echo "DEVICES TGT0=$TGT0 TGT1=$TGT1 DECOY=$DECOY SEED=$SEED"
test -b "$TGT0" && test -b "$TGT1" && test -b "$DECOY" && test -b "$SEED"
test "$TGT0" != "$DECOY" && test "$TGT1" != "$DECOY" && test "$TGT0" != "$TGT1"

# Verify decoy agents pool is never imported during install.
! zpool list -H -o name | grep -qx agents

# Partition both target NVMe drives with GPT: 512 MiB ESP + ZFS remainder.
sgdisk --zap-all "$TGT0"
sgdisk --zap-all "$TGT1"
sgdisk -n 1:2048:+512M -t 1:EF00 -c 1:ELYSIAN_ESP "$TGT0"
sgdisk -n 2:0:0 -t 2:BF00 -c 2:ELYSIAN_RPOOL0 "$TGT0"
sgdisk -n 1:2048:+512M -t 1:EF00 -c 1:ELYSIAN_ESP1 "$TGT1"
sgdisk -n 2:0:0 -t 2:BF00 -c 2:ELYSIAN_RPOOL1 "$TGT1"
partprobe "$TGT0" "$TGT1" || true
udevadm settle || true
sleep 1

P0_ESP="${{TGT0}}p1"; P0_ZFS="${{TGT0}}p2"
P1_ESP="${{TGT1}}p1"; P1_ZFS="${{TGT1}}p2"
test -b "$P0_ESP" && test -b "$P0_ZFS" && test -b "$P1_ESP" && test -b "$P1_ZFS"

mkfs.vfat -F 32 -n ELYSIAN_ESP "$P0_ESP"
mkfs.vfat -F 32 -n ELYS_ESP1 "$P1_ESP"

# Create encrypted dual-NVMe OpenZFS rpool mirror (passphrase fed via stdin from /run/ephemeral-pw).
test -s /run/ephemeral-pw
zpool create -f -o ashift=12 -o autotrim=on \
  -O acltype=posixacl -O xattr=sa -O compression=lz4 -O atime=off \
  -O encryption=aes-256-gcm -O keyformat=passphrase -O keylocation=prompt \
  -O mountpoint=none -R /mnt \
  rpool mirror "$P0_ZFS" "$P1_ZFS" < /run/ephemeral-pw
rm -f /run/ephemeral-pw

zfs create -o mountpoint=none -o canmount=off rpool/nixos
zfs create -o mountpoint=legacy rpool/nixos/root
zfs create -o mountpoint=legacy rpool/nixos/nix
zfs create -o mountpoint=legacy rpool/nixos/var
zfs create -o mountpoint=legacy rpool/nixos/home

ENC=$(zfs get -H -o value encryption rpool)
test "$ENC" = "aes-256-gcm"
zpool status rpool | grep -q "mirror-0"

# Mount target datasets + primary ESP.
mkdir -p /mnt
mount -t zfs rpool/nixos/root /mnt
mkdir -p /mnt/nix /mnt/var /mnt/home /mnt/boot /mnt/root /mnt/etc
mount -t zfs rpool/nixos/nix /mnt/nix
mount -t zfs rpool/nixos/var /mnt/var
mount -t zfs rpool/nixos/home /mnt/home
mount "$P0_ESP" /mnt/boot

# Mount read-only seed squashfs and install real NixOS target closure.
mkdir -p /run/elysian-seed
mount -t squashfs -o ro "$SEED" /run/elysian-seed
source /run/elysian-seed/manifest.env
mkdir -p /mnt/nix/store /mnt/nix/var/nix/profiles
cp -a /run/elysian-seed/store/. /mnt/nix/store/
ln -sfn "$TOPLEVEL" /mnt/nix/var/nix/profiles/system
cp -a /run/elysian-seed/guest_hw_probe.py /mnt/root/guest_hw_probe.py
chmod 0755 /mnt/root/guest_hw_probe.py
if [ -f /run/elysian-seed/kde_desktop_probe.py ]; then
  cp -a /run/elysian-seed/kde_desktop_probe.py /mnt/root/kde_desktop_probe.py
  chmod 0755 /mnt/root/kde_desktop_probe.py
fi
if [ -f /run/elysian-seed/multidisplay_probe.py ]; then
  cp -a /run/elysian-seed/multidisplay_probe.py /mnt/root/multidisplay_probe.py
  chmod 0755 /mnt/root/multidisplay_probe.py
fi
touch /mnt/etc/NIXOS

# Install systemd-boot + real NixOS kernel/initrd onto BOTH ESPs.
for esp_dir in /mnt/boot /run/esp1; do
  if [ "$esp_dir" = "/run/esp1" ]; then
    mkdir -p /run/esp1
    mount "$P1_ESP" /run/esp1
  fi
  mkdir -p "$esp_dir/EFI/BOOT" "$esp_dir/EFI/systemd" "$esp_dir/loader/entries" "$esp_dir/EFI/nixos"
  cp -a /run/elysian-seed/efi/systemd-bootx64.efi "$esp_dir/EFI/BOOT/BOOTX64.EFI"
  cp -a /run/elysian-seed/efi/systemd-bootx64.efi "$esp_dir/EFI/systemd/systemd-bootx64.efi"
  cp -a "/mnt$KERNEL" "$esp_dir/EFI/nixos/bzImage"
  cp -a "/mnt$INITRD" "$esp_dir/EFI/nixos/initrd"
  cat > "$esp_dir/loader/loader.conf" <<LCONF
default elysian-installed.conf
timeout 1
editor no
LCONF
  cat > "$esp_dir/loader/entries/elysian-installed.conf" <<ECONF
title Elysian Realm (Encrypted ZFS Mirror VM)
linux /EFI/nixos/bzImage
initrd /EFI/nixos/initrd
options $KERNEL_PARAMS{extra_suffix}
ECONF
done

sync
umount /run/esp1
umount /run/elysian-seed
umount /mnt/boot /mnt/home /mnt/var /mnt/nix /mnt
zpool sync rpool
zpool export rpool
! zpool list -H -o name | grep -qx agents
echo "INSTALL_MIRROR_OK"
"""


def run_single_cycle(
    *,
    cycle: int,
    qemu_bin: str,
    qemu_img_bin: str,
    swtpm_bin: str,
    ovmf_code: Path,
    ovmf_vars_template: Path,
    iso_path: Path,
    seed_squashfs: Path,
    decoy_img: Path,
    decoy_sha_before: str,
    out_dir: Path,
    work_root: Path,
    enable_iommu: bool,
    profile: str = "minimal",
    desktop_user: str = "elysian",
    launch_app: str = "konsole",
    usb_passthrough: list[str] | None = None,
) -> dict[str, Any]:
    is_multidisplay = profile == "kde-multidisplay"
    is_branded = profile in ("kde-branded-interactive", "kde-multidisplay")
    is_kde = profile in ("kde", "kde-branded-interactive", "kde-multidisplay")
    mem_mib = 6144 if is_kde else 4096
    disk_size = "16G" if is_kde else "8G"
    install_timeout = 600.0 if is_kde else 300.0
    t0 = time.monotonic()
    cycle_dir = work_root / f"cycle-{cycle}"
    cycle_dir.mkdir(parents=True, exist_ok=True)
    ovmf_vars = cycle_dir / "OVMF_VARS.fd"
    shutil.copyfile(ovmf_vars_template, ovmf_vars)
    tgt0 = cycle_dir / "target-nvme0.raw"
    tgt1 = cycle_dir / "target-nvme1.raw"
    _create_sparse_raw(qemu_img_bin, tgt0, disk_size)
    _create_sparse_raw(qemu_img_bin, tgt1, disk_size)

    passphrase = secrets.token_urlsafe(18)
    user_pw = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(12)) if is_branded else ""
    secrets_list = [passphrase] + ([user_pw] if user_pw else [])

    swtpm = SwtpmProc(swtpm_bin, cycle_dir / "swtpm")
    phases: dict[str, Any] = {}
    screenshots: dict[str, Any] = {}

    try:
        swtpm.start()

        # Phase 1: Boot LiveUSB ISO + capture screenshot.
        p1_t0 = time.monotonic()
        live_qmp = cycle_dir / "live-qmp.sock"
        live_argv = build_cyrene_qemu_argv(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            ovmf_vars=ovmf_vars,
            tpm_sock=swtpm.sock_path,
            qmp_sock=live_qmp,
            tgt0=tgt0,
            tgt1=tgt1,
            decoy_agents=decoy_img,
            iso_path=iso_path,
            seed_squashfs=seed_squashfs,
            enable_iommu=enable_iommu,
        )
        live_con = QemuConsole(live_argv, out_dir / f"cycle-{cycle}-live-serial.log", secrets_list)
        try:
            live_con.start()
            _wait_for_live_root(live_con, timeout_s=240.0, label=f"c{cycle}-live-boot")
            screenshots["live_usb"] = capture_screenshot(live_qmp, out_dir, f"cycle-{cycle}-liveusb")
            if is_branded:
                # Stage 1 copy: keep canonical stage-liveusb.png alongside cycle-N-liveusb.png.
                shutil.copyfile(out_dir / f"cycle-{cycle}-liveusb.png", out_dir / "stage-liveusb.png")
            phases["phase1_liveusb_boot"] = {
                "status": "pass",
                "duration_ms": round((time.monotonic() - p1_t0) * 1000.0, 1),
            }

            # Phase 2: Automated encrypted ZFS mirror install (decoy skipped).
            p2_t0 = time.monotonic()
            # Write ephemeral passphrase into guest tmpfs (redacted from serial log).
            live_con.run_cmd(
                f"umask 077; printf '%s\\n' '{passphrase}' > /run/ephemeral-pw",
                timeout_s=30.0,
                label=f"c{cycle}-pw-stage",
            )
            extra_kparams = "video=Virtual-2:1280x800e" if is_multidisplay else ""
            live_con.run_cmd(
                _install_script_for_cycle(extra_kernel_params=extra_kparams),
                timeout_s=install_timeout,
                label=f"c{cycle}-install",
            )
            phases["phase2_encrypted_zfs_install"] = {
                "status": "pass",
                "duration_ms": round((time.monotonic() - p2_t0) * 1000.0, 1),
            }
            live_con.poweroff_and_wait()
        finally:
            live_con.poweroff_and_wait(timeout_s=10.0)

        # Phase 3: ISO ejected -> cold reboot strictly from target NVMe ESP + encrypted rpool.
        # `swtpm socket` exits when its client disconnects, so restart it on the
        # same persistent TPM2 state directory before the cold reboot.
        swtpm.stop()
        swtpm.start()
        p3_t0 = time.monotonic()
        boot_qmp = cycle_dir / "installed-qmp.sock"
        boot_argv = build_cyrene_qemu_argv(
            qemu_bin=qemu_bin,
            ovmf_code=ovmf_code,
            ovmf_vars=ovmf_vars,
            tpm_sock=swtpm.sock_path,
            qmp_sock=boot_qmp,
            tgt0=tgt0,
            tgt1=tgt1,
            decoy_agents=decoy_img,
            iso_path=None,
            seed_squashfs=None,
            mem_mib=mem_mib,
            enable_iommu=enable_iommu,
            dual_head=is_multidisplay,
            usb_passthrough=usb_passthrough,
        )
        assert "-cdrom" not in boot_argv
        boot_con = QemuConsole(boot_argv, out_dir / f"cycle-{cycle}-installed-serial.log", secrets_list)
        try:
            boot_con.start()
            boot_con.wait_for(
                RPOOL_PASSPHRASE_RE,
                timeout_s=240.0,
                label=f"c{cycle}-rpool-passphrase-prompt",
            )
            boot_con.send_line(passphrase)
            login_mark = boot_con.mark()
            matched_boot = boot_con.wait_for(
                rf"(?:elysian-(?:cyrene|kde)-vm login:|{INSTALLED_PROMPT_RE})",
                offset=login_mark,
                timeout_s=240.0,
                label=f"c{cycle}-installed-boot",
            )
            if not re.search(INSTALLED_PROMPT_RE, matched_boot, re.MULTILINE):
                root_mark = boot_con.mark()
                boot_con.send_line("root")
                boot_con.wait_for(INSTALLED_PROMPT_RE, offset=root_mark, timeout_s=30.0, label=f"c{cycle}-root-login")
            phases["phase3_iso_eject_cold_reboot"] = {
                "status": "pass",
                "duration_ms": round((time.monotonic() - p3_t0) * 1000.0, 1),
            }

            # Phase 4: In-guest hardware/subsystem probe + post-install screenshot.
            p4_t0 = time.monotonic()
            jtok = secrets.token_hex(4)
            jbegin = f"__PROBE_JSON_BEGIN_{jtok}__"
            jend = f"__PROBE_JSON_END_{jtok}__"
            probe_out = boot_con.run_cmd(
                f"python3 -B /root/guest_hw_probe.py --allow-scrub > /tmp/hw_probe.json || true;"
                f" printf '\\n%s%s\\n' '__PROBE_JSON_' 'BEGIN_{jtok}__'"
                f" && cat /tmp/hw_probe.json"
                f" && printf '\\n%s%s\\n' '__PROBE_JSON_' 'END_{jtok}__'",
                timeout_s=120.0,
                label=f"c{cycle}-hw-probe",
            )
            probe_report = _extract_marked_json(probe_out, jbegin, jend)
            probe_errs = validate_probe_report(probe_report)
            if probe_errs:
                raise BringupError(f"c{cycle}: invalid probe report: {probe_errs}")

            # Extra networking/firewall/SSH binary smoke inside installed guest.
            net_extra = boot_con.run_cmd(
                "nft list ruleset >/dev/null && command -v ssh >/dev/null && echo NET_FW_SSH_OK",
                timeout_s=30.0,
                label=f"c{cycle}-net-fw-ssh",
            )
            assert "NET_FW_SSH_OK" in net_extra

            screenshots["installed_boot"] = capture_screenshot(
                boot_qmp,
                out_dir,
                f"cycle-{cycle}-installed",
                device="gpu0" if is_multidisplay else None,
                head=0 if is_multidisplay else None,
            )
            phases["phase4_guest_hw_probe"] = {
                "status": "pass" if probe_report["overall"]["verdict"] == "pass" else "fail",
                "duration_ms": round((time.monotonic() - p4_t0) * 1000.0, 1),
                "probe_report": probe_report,
            }

            if is_branded:
                # Stage 3: Branded SDDM Wayland login screen -> real QMP send-key login.
                p3b_t0 = time.monotonic()
                boot_con.run_cmd(
                    f"""set -euo pipefail
for i in $(seq 1 90); do
  if pgrep -f sddm-greeter-qt6 >/dev/null; then
    break
  fi
  sleep 1
done
sleep 6
pgrep -f sddm-greeter-qt6 >/dev/null || (echo "ERR: sddm-greeter-qt6 not running"; journalctl -b -u display-manager.service --no-pager -n 40; exit 1)
ps aux | grep sddm-greeter || true
journalctl -b -u display-manager.service --no-pager -n 25 || true
printf '%s:%s\\n' '{desktop_user}' '{user_pw}' | chpasswd
echo "SDDM_GREETER_READY"
""",
                    timeout_s=150.0,
                    label=f"c{cycle}-sddm-ready",
                )
                screenshots["sddm_login"] = capture_screenshot(
                    boot_qmp,
                    out_dir,
                    "stage-sddm-login",
                    device="gpu0" if is_multidisplay else None,
                    head=0 if is_multidisplay else None,
                )
                # Type ephemeral lowercase password via real QMP send-key + Enter.
                type_text_via_qmp(boot_qmp, user_pw, press_enter=True)
                phases["phase3b_interactive_sddm_login"] = {
                    "status": "pass",
                    "duration_ms": round((time.monotonic() - p3b_t0) * 1000.0, 1),
                }

            if is_kde:
                p4b_t0 = time.monotonic()
                # Wait for SDDM + KWin Wayland + Plasma 6 desktop + PipeWire to settle.
                try:
                    boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
READY=0
WSOCK=""
for i in $(seq 1 90); do
  DM_OK=0
  if systemctl is-active --quiet display-manager.service || systemctl is-active --quiet sddm.service; then
    DM_OK=1
  fi
  WSOCK=$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' 2>/dev/null | sort | head -n 1 || true)
  if [ "$DM_OK" -eq 1 ] \
     && systemctl is-active --quiet graphical.target \
     && pgrep -u "{desktop_user}" -f kwin_wayland >/dev/null \
     && pgrep -u "{desktop_user}" -f plasmashell >/dev/null \
     && [ -n "$WSOCK" ]; then
    READY=1
    break
  fi
  sleep 1
done
if [ "$READY" -ne 1 ]; then
  echo "=== KDE_DIAG_HOME_DRI ==="
  ls -la /home /home/{desktop_user} /dev/dri 2>&1 || true
  echo "=== KDE_DIAG_UID1000_JOURNAL ==="
  journalctl -b _UID=$(id -u {desktop_user}) --no-pager -n 60 2>&1 || true
  echo "=== KDE_DIAG_SDDM_HELPER_JOURNAL ==="
  journalctl -b | grep -iE "sddm|startplasma|kwin_wayland|wayland-session|plasma-dbus|drm|virtio_gpu|egl|gbm|vulkan" | grep -v "Ignoring duplicate" | tail -n 80 || true
  echo "=== KDE_DIAG_MANUAL_TRY ==="
  ls -la /home/{desktop_user}/.local/share/sddm/ /run/user/$(id -u {desktop_user}) 2>&1 || true
  cat /home/{desktop_user}/.local/share/sddm/wayland-session.log 2>&1 || true
  echo "=== KDE_DIAG_COREDUMPS ==="
  coredumpctl list --no-pager 2>&1 || true
  echo "=== KDE_DIAG_FAILED ==="
  systemctl --failed --no-pager 2>&1 || true
  echo "=== KDE_DIAG_DIAG_DONE ==="
  exit 1
fi
sleep 14
echo "KDE_DESKTOP_READY WSOCK=$(basename "$WSOCK")"
""",
                        timeout_s=180.0,
                        label=f"c{cycle}-kde-ready",
                    )
                except BringupError:
                    capture_screenshot(boot_qmp, out_dir, f"cycle-{cycle}-diag")
                    raise
                desktop_stem = "multidisplay-desktop-head0" if is_multidisplay else ("stage-kde-desktop" if is_branded else f"cycle-{cycle}-desktop")
                screenshots["kde_desktop"] = capture_screenshot(
                    boot_qmp,
                    out_dir,
                    desktop_stem,
                    device="gpu0" if is_multidisplay else None,
                    head=0 if is_multidisplay else None,
                )
                if is_multidisplay:
                    # Inspect DRM connectors & explicitly arrange extended dual-head
                    # (Virtual-1 1280x800@0,0 + Virtual-2 1280x800@1280,0) before wallpaper.
                    boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
echo "=== DRM CONNECTORS ==="
for f in /sys/class/drm/card*-*/status; do
  [ -e "$f" ] && printf '%s: %s\\n' "$f" "$(cat "$f")"
done
if [ -e /sys/class/drm/card0-Virtual-2/status ] && [ "$(cat /sys/class/drm/card0-Virtual-2/status)" != "connected" ]; then
  echo on > /sys/class/drm/card0-Virtual-2/status || true
  sleep 2
fi
echo "=== KSCREEN BEFORE ==="
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  kscreen-doctor -o || true
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  python3 -B - <<'PYKS'
import json, subprocess, sys
raw = subprocess.check_output(["kscreen-doctor", "-j"], text=True)
data = json.loads(raw)
outs = {{o.get("name"): o for o in data.get("outputs", []) if isinstance(o, dict)}}
print("KSCREEN_OUTPUTS:", sorted(outs.keys()), file=sys.stderr)
if "Virtual-2" not in outs:
    print("WARN: Virtual-2 not visible in kscreen-doctor -j", file=sys.stderr)
else:
    def pick_mode(out, candidates):
        for target_w, target_h in candidates:
            for m in out.get("modes", []):
                sz = m.get("size", {{}})
                if sz.get("width") == target_w and sz.get("height") == target_h:
                    return str(m["id"]), f"{{target_w}}x{{target_h}}"
        return None, None
    v1_mode, _ = pick_mode(outs.get("Virtual-1", {{}}), [(1280, 800), (1280, 720)]) if "Virtual-1" in outs else (None, None)
    v2_mode, v2_res = pick_mode(outs["Virtual-2"], [(1280, 800), (1280, 720), (1920, 1080), (1024, 768)])
    print(f"V2_INIT_MODE={{v2_res}} id={{v2_mode}}", file=sys.stderr)
    args = ["kscreen-doctor"]
    if "Virtual-1" in outs:
        args.append("output.Virtual-1.enable")
        if v1_mode:
            args.append(f"output.Virtual-1.mode.{{v1_mode}}")
        args.extend(["output.Virtual-1.scale.1", "output.Virtual-1.position.0,0"])
    args.append("output.Virtual-2.enable")
    if v2_mode:
        args.append(f"output.Virtual-2.mode.{{v2_mode}}")
    args.extend(["output.Virtual-2.scale.1", "output.Virtual-2.position.1280,0"])
    subprocess.check_call(args)
PYKS
sleep 3
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  elysian-apply-wallpaper || true
sleep 4
echo "MULTI_WALLPAPER_OK"
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-multi-wallpaper",
                    )
                    screenshots["kde_desktop"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-desktop-head0", device="gpu0", head=0
                    )
                    screenshots["kde_desktop_head1"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-desktop-head1", device="gpu0", head=1
                    )

                dtok = secrets.token_hex(4)
                dbegin = f"__KDE_JSON_BEGIN_{dtok}__"
                dend = f"__KDE_JSON_END_{dtok}__"
                if is_branded:
                    # Stage 5: Launch Konsole (system status) + Dolphin ($HOME on rpool/nixos/home).
                    app_launch = f"""
KONSOLE_BIN=$(command -v konsole)
DOLPHIN_BIN=$(command -v dolphin)
test -x "$KONSOLE_BIN" && test -x "$DOLPHIN_BIN"
systemd-run --user -M {desktop_user}@ \
  --setenv=WAYLAND_DISPLAY="$WSOCK" \
  --setenv=QT_QPA_PLATFORM=wayland \
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" \
  --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  --unit=elysian-konsole-smoke -- "$KONSOLE_BIN" -e sh -c 'uname -a; echo ""; zpool status rpool; echo ""; zfs list rpool/nixos; echo ""; wpctl status | head -n 16; exec bash' >/dev/null 2>&1 || true
sleep 2
systemd-run --user -M {desktop_user}@ \
  --setenv=WAYLAND_DISPLAY="$WSOCK" \
  --setenv=QT_QPA_PLATFORM=wayland \
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" \
  --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  --unit=elysian-dolphin-smoke -- "$DOLPHIN_BIN" "/home/{desktop_user}" >/dev/null 2>&1 || true
sleep 8
pgrep -u "{desktop_user}" -f dolphin >/dev/null || (echo "ERR: dolphin not alive"; exit 1)
"""
                else:
                    app_launch = f"""
APP_BIN=$(command -v {launch_app})
test -x "$APP_BIN"
systemd-run --user -M {desktop_user}@ \
  --setenv=WAYLAND_DISPLAY="$WSOCK" \
  --setenv=QT_QPA_PLATFORM=wayland \
  --setenv=XDG_RUNTIME_DIR="/run/user/$UID_E" \
  --setenv=DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  --unit=elysian-app-smoke -- "$APP_BIN" >/dev/null 2>&1 || true
sleep 6
"""
                kde_out = boot_con.run_cmd(
                    f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
test -n "$WSOCK"
{app_launch}
python3 -B /root/kde_desktop_probe.py --user {desktop_user} --wayland-socket "$WSOCK" --launch-app {launch_app} > /tmp/kde_probe.json || true
printf '\\n%s%s\\n' '__KDE_JSON_' 'BEGIN_{dtok}__'
cat /tmp/kde_probe.json
printf '\\n%s%s\\n' '__KDE_JSON_' 'END_{dtok}__'
""",
                    timeout_s=150.0,
                    label=f"c{cycle}-kde-probe",
                )
                kde_report = _extract_marked_json(kde_out, dbegin, dend)
                kde_errs = validate_kde_probe_report(kde_report)
                if kde_errs:
                    raise BringupError(f"c{cycle}: invalid KDE probe report: {kde_errs}")
                app_stem = "stage-userspace-apps" if is_branded else f"cycle-{cycle}-desktop-app"
                screenshots["kde_desktop_app"] = capture_screenshot(
                    boot_qmp,
                    out_dir,
                    app_stem,
                    device="gpu0" if is_multidisplay else None,
                    head=0 if is_multidisplay else None,
                )
                kde_ok = kde_report.get("overall", {}).get("verdict") == "pass"
                phases["phase4b_kde_desktop_probe"] = {
                    "status": "pass" if kde_ok else "fail",
                    "duration_ms": round((time.monotonic() - p4b_t0) * 1000.0, 1),
                    "kde_report": kde_report,
                }

                if is_multidisplay:
                    p4m_t0 = time.monotonic()
                    app_args = "--app konsole --app dolphin" if is_branded else f"--app {launch_app}"
                    # 1. Verify initial extended dual-head geometry + live apps.
                    mtok = secrets.token_hex(4)
                    mbegin = f"__MULTI_JSON_BEGIN_{mtok}__"
                    mend = f"__MULTI_JSON_END_{mtok}__"
                    md_initial = boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
python3 -B /root/multidisplay_probe.py --user {desktop_user} --wayland-socket "$WSOCK" --mode verify {app_args} > /tmp/md_verify.json || true
printf '\\n%s%s\\n' '__MULTI_JSON_' 'BEGIN_{mtok}__'
cat /tmp/md_verify.json
printf '\\n%s%s\\n' '__MULTI_JSON_' 'END_{mtok}__'
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-md-verify",
                    )
                    md_verify_report = _extract_marked_json(md_initial, mbegin, mend)

                    # 2. Apply mixed resolution + fractional scale (1.25) on Virtual-2 via kscreen-doctor,
                    #    picking the first available distinct mode (preferring 1920x1080, 1024x768, 1280x720).
                    mtok2 = secrets.token_hex(4)
                    mbegin2 = f"__MULTI_JSON_BEGIN_{mtok2}__"
                    mend2 = f"__MULTI_JSON_END_{mtok2}__"
                    md_mixed_out = boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
MIXED_MODE=$(runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  python3 -B - <<'PYMX'
import json, subprocess, sys
data = json.loads(subprocess.check_output(["kscreen-doctor", "-j"], text=True))
v2 = next((o for o in data.get("outputs", []) if o.get("name") == "Virtual-2"), None)
if not v2:
    print("1024x768")
    sys.exit(0)
modes = v2.get("modes", [])
by_res = {{}}
for m in modes:
    sz = m.get("size", {{}})
    key = f"{{sz.get('width')}}x{{sz.get('height')}}"
    if key not in by_res:
        by_res[key] = str(m["id"])
chosen = None
for cand in ("1920x1080", "1024x768", "1280x720", "1440x900", "1600x900"):
    if cand in by_res:
        chosen = cand
        break
if not chosen:
    chosen = next((k for k in sorted(by_res) if k != "1280x800"), "1280x800")
mid = by_res.get(chosen)
cmd = ["kscreen-doctor", "output.Virtual-2.enable"]
if mid:
    cmd.append(f"output.Virtual-2.mode.{{mid}}")
cmd.extend(["output.Virtual-2.scale.1.25", "output.Virtual-2.position.1280,0"])
subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(chosen)
PYMX
)
sleep 3
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  elysian-apply-wallpaper || true
sleep 3
python3 -B /root/multidisplay_probe.py --user {desktop_user} --wayland-socket "$WSOCK" --mode mixed --mixed-mode "$MIXED_MODE" --mixed-scale 1.25 {app_args} > /tmp/md_mixed.json || true
printf '\\n%s%s\\n' '__MULTI_JSON_' 'BEGIN_{mtok2}__'
cat /tmp/md_mixed.json
printf '\\n%s%s\\n' '__MULTI_JSON_' 'END_{mtok2}__'
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-md-mixed",
                    )
                    md_mixed_report = _extract_marked_json(md_mixed_out, mbegin2, mend2)
                    screenshots["mixed_head0"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-mixed-head0", device="gpu0", head=0
                    )
                    screenshots["mixed_head1"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-mixed-head1", device="gpu0", head=1
                    )

                    # 3. Hotplug cycle: disable Virtual-2 -> verify apps survive -> re-enable -> restore wallpaper.
                    mtok3 = secrets.token_hex(4)
                    mbegin3 = f"__MULTI_JSON_BEGIN_{mtok3}__"
                    mend3 = f"__MULTI_JSON_END_{mtok3}__"
                    md_off_out = boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  kscreen-doctor output.Virtual-2.disable || true
sleep 3
python3 -B /root/multidisplay_probe.py --user {desktop_user} --wayland-socket "$WSOCK" --mode hotplug-off {app_args} > /tmp/md_off.json || true
printf '\\n%s%s\\n' '__MULTI_JSON_' 'BEGIN_{mtok3}__'
cat /tmp/md_off.json
printf '\\n%s%s\\n' '__MULTI_JSON_' 'END_{mtok3}__'
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-md-hotplug-off",
                    )
                    md_off_report = _extract_marked_json(md_off_out, mbegin3, mend3)

                    mtok4 = secrets.token_hex(4)
                    mbegin4 = f"__MULTI_JSON_BEGIN_{mtok4}__"
                    mend4 = f"__MULTI_JSON_END_{mtok4}__"
                    md_on_out = boot_con.run_cmd(
                        f"""set -euo pipefail
UID_E=$(id -u {desktop_user})
WSOCK=$(basename "$(find "/run/user/$UID_E" -maxdepth 1 -type s -name 'wayland-[0-9]*' | sort | head -n 1)")
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  python3 -B - <<'PYON'
import json, subprocess, sys
data = json.loads(subprocess.check_output(["kscreen-doctor", "-j"], text=True))
v2 = next((o for o in data.get("outputs", []) if o.get("name") == "Virtual-2"), None)
if v2:
    mid = None
    for tw, th in ((1280, 800), (1280, 720), (1024, 768), (1920, 1080)):
        mid = next((str(m["id"]) for m in v2.get("modes", []) if m.get("size", {{}}).get("width") == tw and m.get("size", {{}}).get("height") == th), None)
        if mid:
            break
    cmd = ["kscreen-doctor", "output.Virtual-2.enable"]
    if mid:
        cmd.append(f"output.Virtual-2.mode.{{mid}}")
    cmd.extend(["output.Virtual-2.scale.1", "output.Virtual-2.position.1280,0"])
    subprocess.check_call(cmd)
PYON
sleep 3
runuser -u "{desktop_user}" -- env \
  WAYLAND_DISPLAY="$WSOCK" \
  XDG_RUNTIME_DIR="/run/user/$UID_E" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_E/bus" \
  elysian-apply-wallpaper || true
sleep 4
python3 -B /root/multidisplay_probe.py --user {desktop_user} --wayland-socket "$WSOCK" --mode hotplug-on {app_args} > /tmp/md_on.json || true
printf '\\n%s%s\\n' '__MULTI_JSON_' 'BEGIN_{mtok4}__'
cat /tmp/md_on.json
printf '\\n%s%s\\n' '__MULTI_JSON_' 'END_{mtok4}__'
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-md-hotplug-on",
                    )
                    md_on_report = _extract_marked_json(md_on_out, mbegin4, mend4)
                    screenshots["replug_head0"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-replug-head0", device="gpu0", head=0
                    )
                    screenshots["replug_head1"] = capture_screenshot(
                        boot_qmp, out_dir, "multidisplay-replug-head1", device="gpu0", head=1
                    )
                    def _md_stage_ok(rep: dict[str, Any], *, require_mixed: bool) -> bool:
                        if not rep.get("accounting_ok"):
                            return False
                        counts = rep.get("counts", {})
                        if counts.get("fail", 1) != 0:
                            return False
                        if require_mixed:
                            return rep.get("overall", {}).get("verdict") == "pass"
                        # Non-`mixed` modes intentionally mark `mixed_mode_and_scale`
                        # skipped (`not-applicable-in-mode-<m>`), producing exit_code=2
                        # / verdict="incomplete" when all 7 applicable checks pass.
                        skipped = [
                            c.get("name") for c in rep.get("checks", []) if c.get("status") == "skipped"
                        ]
                        return skipped == ["mixed_mode_and_scale"]

                    md_all_ok = (
                        _md_stage_ok(md_verify_report, require_mixed=False)
                        and _md_stage_ok(md_mixed_report, require_mixed=True)
                        and _md_stage_ok(md_off_report, require_mixed=False)
                        and _md_stage_ok(md_on_report, require_mixed=False)
                    )
                    phases["phase4d_multidisplay_probe"] = {
                        "status": "pass" if md_all_ok else "fail",
                        "duration_ms": round((time.monotonic() - p4m_t0) * 1000.0, 1),
                        "verify": md_verify_report,
                        "mixed": md_mixed_report,
                        "hotplug_off": md_off_report,
                        "hotplug_on": md_on_report,
                    }

                if is_branded:
                    # Stage 6: Branded KDE lockscreen + unlock (BOTH heads on multidisplay!).
                    p6_t0 = time.monotonic()
                    boot_con.run_cmd(
                        f"""set -euo pipefail
SID=$(loginctl list-sessions --no-legend | awk '$3 == "{desktop_user}" && $5 != "" {{print $1; exit}}')
if [ -z "$SID" ]; then
  SID=$(loginctl list-sessions --no-legend | awk '$3 == "{desktop_user}" {{print $1; exit}}')
fi
test -n "$SID"
loginctl lock-session "$SID"
for i in $(seq 1 30); do
  if pgrep -u "{desktop_user}" -f kscreenlocker_greet >/dev/null; then
    break
  fi
  sleep 1
done
sleep 6
pgrep -u "{desktop_user}" -f kscreenlocker_greet >/dev/null || (echo "ERR: kscreenlocker_greet not running"; exit 1)
echo "KDE_LOCKED SID=$SID"
""",
                        timeout_s=90.0,
                        label=f"c{cycle}-kde-lock",
                    )
                    if is_multidisplay:
                        screenshots["lock_head0"] = capture_screenshot(
                            boot_qmp, out_dir, "multidisplay-lock-head0", device="gpu0", head=0
                        )
                        screenshots["lock_head1"] = capture_screenshot(
                            boot_qmp, out_dir, "multidisplay-lock-head1", device="gpu0", head=1
                        )
                    else:
                        screenshots["kde_lockscreen"] = capture_screenshot(boot_qmp, out_dir, "stage-kde-lockscreen")
                    boot_con.run_cmd(
                        f"""set -euo pipefail
SID=$(loginctl list-sessions --no-legend | awk '$3 == "{desktop_user}" && $5 != "" {{print $1; exit}}')
if [ -z "$SID" ]; then
  SID=$(loginctl list-sessions --no-legend | awk '$3 == "{desktop_user}" {{print $1; exit}}')
fi
loginctl unlock-session "$SID"
for i in $(seq 1 30); do
  if ! pgrep -u "{desktop_user}" -f kscreenlocker_greet >/dev/null; then
    break
  fi
  sleep 1
done
sleep 4
! pgrep -u "{desktop_user}" -f kscreenlocker_greet >/dev/null || (echo "ERR: still locked"; exit 1)
echo "KDE_UNLOCKED"
""",
                        timeout_s=60.0,
                        label=f"c{cycle}-kde-unlock",
                    )
                    screenshots["kde_unlocked"] = capture_screenshot(
                        boot_qmp,
                        out_dir,
                        "stage-kde-unlocked",
                        device="gpu0" if is_multidisplay else None,
                        head=0 if is_multidisplay else None,
                    )
                    phases["phase4c_lock_unlock"] = {
                        "status": "pass",
                        "duration_ms": round((time.monotonic() - p6_t0) * 1000.0, 1),
                    }
            boot_con.poweroff_and_wait()
        finally:
            boot_con.poweroff_and_wait(timeout_s=10.0)
    finally:
        swtpm.stop()

    # Phase 5: Anti-clobber SHA-256 check + cleanup of ephemeral target disks.
    p5_t0 = time.monotonic()
    decoy_sha_after = sha256_file(decoy_img)
    anti_clobber_ok = decoy_sha_after == decoy_sha_before
    shutil.rmtree(cycle_dir, ignore_errors=True)
    phases["phase5_anticlobber_and_cleanup"] = {
        "status": "pass" if anti_clobber_ok else "fail",
        "decoy_sha256_before": decoy_sha_before,
        "decoy_sha256_after": decoy_sha_after,
        "anti_clobber_ok": anti_clobber_ok,
        "duration_ms": round((time.monotonic() - p5_t0) * 1000.0, 1),
    }

    cycle_ok = all(p["status"] == "pass" for p in phases.values())
    return {
        "cycle": cycle,
        "status": "pass" if cycle_ok else "fail",
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "phases": phases,
        "screenshots": screenshots,
    }


def render_markdown(summary: dict[str, Any]) -> str:
    profile = summary.get("profile", "minimal")
    lines = [
        f"# Elysian Realm Live-VM Bring-Up Soak Report (`profile={profile}`)",
        "",
        f"- **Schema:** `{summary['schema']}`",
        f"- **Overall:** **{summary['overall']['verdict'].upper()}** (`{summary['passed_cycles']}/{summary['total_cycles']}` cycles passed)",
        f"- **Decoy `agents` NVMe SHA-256 (pre-install):** `{summary['decoy_agents_sha256_initial']}`",
        f"- **IOMMU enabled:** `{summary['iommu_enabled']}`",
        "",
        "| Cycle | Verdict | Duration (s) | LiveUSB Shot | Installed Shot | Desktop Shot | App Shot | Anti-Clobber | Probes Passed | KDE Audit |",
        "| --- | --- | ---: | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for c in summary["cycles"]:
        pr = c["phases"].get("phase4_guest_hw_probe", {}).get("probe_report", {})
        pc = pr.get("counts", {})
        pstr = f"{pc.get('pass', 0)}/{pc.get('total', 0)}" if pc else "n/a"
        kr = c["phases"].get("phase4b_kde_desktop_probe", {}).get("kde_report", {})
        kc = kr.get("counts", {})
        kstr = f"{kc.get('pass', 0)}/{kc.get('total', 0)}" if kc else "n/a"
        ac = "OK" if c["phases"]["phase5_anticlobber_and_cleanup"]["anti_clobber_ok"] else "FAIL"
        ls = Path(c["screenshots"]["live_usb"]["png"]).name if "live_usb" in c["screenshots"] else "n/a"
        ins = Path(c["screenshots"]["installed_boot"]["png"]).name if "installed_boot" in c["screenshots"] else "n/a"
        dsk = Path(c["screenshots"]["kde_desktop"]["png"]).name if "kde_desktop" in c["screenshots"] else "n/a"
        app = Path(c["screenshots"]["kde_desktop_app"]["png"]).name if "kde_desktop_app" in c["screenshots"] else "n/a"
        lines.append(
            f"| {c['cycle']} | **{c['status'].upper()}** | {c['duration_ms'] / 1000.0:.1f} | `{ls}` | `{ins}` | `{dsk}` | `{app}` | {ac} | {pstr} | {kstr} |"
        )
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iso", required=True)
    p.add_argument("--seed-squashfs", required=True)
    p.add_argument("--ovmf-code", required=True)
    p.add_argument("--ovmf-vars", required=True)
    p.add_argument("--qemu-bin", default="qemu-system-x86_64")
    p.add_argument("--qemu-img-bin", default="qemu-img")
    p.add_argument("--swtpm-bin", default="swtpm")
    p.add_argument("--cycles", type=int, default=3)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--no-iommu", action="store_true")
    p.add_argument(
        "--profile",
        choices=("minimal", "kde", "kde-branded-interactive", "kde-multidisplay"),
        default="minimal",
    )
    p.add_argument("--desktop-user", default="elysian")
    p.add_argument("--launch-app", default="konsole")
    p.add_argument(
        "--usb-pass",
        action="append",
        default=[],
        help="Opt-in host USB passthrough VID:PID on xhci.0 (repeatable; installed boot phase only)",
    )
    p.add_argument(
        "--usb-block",
        action="append",
        default=[],
        help="Additional host USB VID:PID entries to unconditionally refuse (repeatable)",
    )
    p.add_argument(
        "--allow-hid",
        action="store_true",
        help="Allow USB HID boot keyboard/mouse passthrough (still refuses root hubs, blocked IDs, and mounted/ZFS storage)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.cycles < 1 or args.cycles > 10:
        raise SafetyError("cycles must be in [1, 10]")
    iso_path = Path(validate_ephemeral_path(args.iso, label="iso"))
    seed_path = Path(validate_ephemeral_path(args.seed_squashfs, label="seed_squashfs"))
    ovmf_code = Path(validate_ephemeral_path(args.ovmf_code, label="ovmf_code"))
    ovmf_vars = Path(validate_ephemeral_path(args.ovmf_vars, label="ovmf_vars"))
    out_dir = Path(validate_ephemeral_path(args.out_dir, label="out_dir"))
    out_dir.mkdir(parents=True, exist_ok=True)
    enable_iommu = not args.no_iommu
    usb_passthrough = validate_usb_passthrough(
        args.usb_pass,
        blocked_vidpids=args.usb_block,
        allow_hid=args.allow_hid,
    )

    work_root = Path(tempfile.mkdtemp(prefix="elysian-vm-bringup-"))
    cycles_out: list[dict[str, Any]] = []
    try:
        decoy_img = work_root / "agents-decoy.raw"
        decoy_sha0 = create_decoy_agents_image(
            qemu_bin=args.qemu_bin,
            qemu_img_bin=args.qemu_img_bin,
            swtpm_bin=args.swtpm_bin,
            ovmf_code=ovmf_code,
            ovmf_vars_template=ovmf_vars,
            iso_path=iso_path,
            work_dir=work_root,
            out_img=decoy_img,
            enable_iommu=enable_iommu,
        )
        print(f"Pre-seeded synthetic decoy agents pool SHA-256: {decoy_sha0}", flush=True)

        for idx in range(1, args.cycles + 1):
            print(f"=== Starting clean-slate cycle {idx}/{args.cycles} ===", flush=True)
            res = run_single_cycle(
                cycle=idx,
                qemu_bin=args.qemu_bin,
                qemu_img_bin=args.qemu_img_bin,
                swtpm_bin=args.swtpm_bin,
                ovmf_code=ovmf_code,
                ovmf_vars_template=ovmf_vars,
                iso_path=iso_path,
                seed_squashfs=seed_path,
                decoy_img=decoy_img,
                decoy_sha_before=decoy_sha0,
                out_dir=out_dir,
                work_root=work_root,
                enable_iommu=enable_iommu,
                profile=args.profile,
                desktop_user=args.desktop_user,
                launch_app=args.launch_app,
                usb_passthrough=usb_passthrough,
            )
            cycles_out.append(res)
            print(
                f"=== Cycle {idx}/{args.cycles}: {res['status'].upper()} ({res['duration_ms'] / 1000.0:.1f}s) ===",
                flush=True,
            )
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    passed = sum(1 for c in cycles_out if c["status"] == "pass")
    ok = passed == args.cycles
    summary: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "profile": args.profile,
        "total_cycles": args.cycles,
        "passed_cycles": passed,
        "iommu_enabled": enable_iommu,
        "decoy_agents_sha256_initial": decoy_sha0,
        "read_only_host": not usb_passthrough,
        "host_devices_touched": [f"usb:{vp}" for vp in usb_passthrough],
        "cycles": cycles_out,
        "overall": {"verdict": "pass" if ok else "fail", "exit_code": 0 if ok else 1},
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "summary.md").write_text(render_markdown(summary), encoding="utf-8")
    print(render_markdown(summary), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
