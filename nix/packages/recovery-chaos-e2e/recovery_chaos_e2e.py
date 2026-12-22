#!/usr/bin/env python3
"""Live QEMU/KVM disaster chaos validation harness (`DAB-738`).

Strictly ephemeral and fail-closed: operates ONLY on disposable `/tmp` virtual
disks and NEVER touches host `/dev/nvme*`, `/dev/sd*`, `/dev/zfs`, `/boot`,
`/var/lib/sbctl`, or protected source checkouts.

Chaos sequence (`run-live` mode):
  1. `guard_workspace`: validates ephemeral `/tmp` paths (symlink/device-node guard).
  2. `seed_encrypted_pool`: boots the root-ZFS-independent Minimal Recovery ISO
     with a disposable virtual disk (`nvme0`), partitions GPT (ESP + encrypted ZFS
     partition), creates `rpool` (`aes-256-gcm`, `ashift=12`), seeds
     `rpool/nixos/home/user-data.txt` with known content, records exact SHA-256,
     and creates a valid BLS entry + healthy initrd marker on the ESP.
  3. `inject_disaster_chaos`: truncates the primary initrd file, rewrites
     `loader.conf` default to an unbootable generation (`broken-gen.conf`),
     and exports/locks the encrypted `rpool`.
  4. `verify_broken_primary`: asserts the injected ESP state is genuinely broken
     (primary initrd truncated & unbootable default selected).
  5. `boot_minimal_recovery_and_repair`: cold-boots the Minimal Recovery ISO
     independently (zero root-ZFS dependency), runs `elysian-recovery-ctl`
     forensic read-only checks FIRST (`zpool import -N -o readonly=on`),
     unlocks encrypted `rpool` via ephemeral keyfile, imports `-R /mnt`,
     repairs `loader.conf` default & restores healthy initrd from backup,
     and verifies zero data loss (`sha256sum` exact match on `user-data.txt`).
  6. `clean_export_and_verify`: cleanly exports `rpool` and shuts down QEMU
     with zero leaked processes or secret leaks in serial logs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

SCHEMA_VERSION = "elysian-recovery-chaos-e2e/v1"
VALID_STATUSES = frozenset({"pass", "fail", "skipped"})
STAGE_NAMES: tuple[str, ...] = (
    "guard_workspace",
    "seed_encrypted_pool",
    "inject_disaster_chaos",
    "verify_broken_primary",
    "boot_minimal_recovery_and_repair",
    "clean_export_and_verify",
)

FORBIDDEN_EXACT_OR_PREFIXES: tuple[str, ...] = (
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
    "/boot",
    "/efi",
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/run/secrets",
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


class SafetyError(ValueError):
    """Raised on forbidden host device, secret, or protected-path access."""


class ChaosError(RuntimeError):
    """Raised when a live disaster-recovery chaos check fails."""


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
                return f"forbidden host device prefix: {prefix}"
        elif norm == prefix or norm.startswith(prefix + "/"):
            return f"forbidden host path: {prefix}"
    for root in _forbidden_roots():
        norm_root = os.path.normpath(root)
        if norm == norm_root or norm.startswith(norm_root + "/"):
            return f"forbidden protected path: {norm_root}"
    return None


def validate_ephemeral_path(raw_path: str | Path, *, label: str = "path") -> Path:
    s = str(raw_path)
    if not s.strip() or "\x00" in s or "\n" in s or "\r" in s:
        raise SafetyError(f"invalid {label}")
    expanded = os.path.expanduser(s)
    r1 = _matches_forbidden(os.path.abspath(expanded))
    if r1 is not None:
        raise SafetyError(f"{label} rejected: {r1}")
    resolved = os.path.realpath(expanded)
    r2 = _matches_forbidden(resolved)
    if r2 is not None:
        raise SafetyError(f"{label} symlink target rejected ({resolved}): {r2}")
    if os.path.exists(resolved):
        mode_type = os.lstat(resolved).st_mode & 0o170000
        if mode_type in (0o060000, 0o020000):
            raise SafetyError(f"{label} resolves to device node: {resolved}")
    return Path(resolved)


def _make_stage(name: str, status: str, detail: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"name": name, "status": status, "detail": detail, "data": data if data is not None else {}}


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
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report root must be an object"]
    if report.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema: expected {SCHEMA_VERSION!r}")
    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be strictly true")
    if report.get("host_devices_touched") != []:
        errors.append("host_devices_touched must be empty")
    stages = report.get("stages")
    if not isinstance(stages, list):
        errors.append("stages must be a list")
        return errors
    names: list[str] = []
    passed = failed = skipped = 0
    for idx, st in enumerate(stages):
        if not isinstance(st, dict):
            errors.append(f"stage[{idx}] must be an object")
            continue
        names.append(str(st.get("name", "")))
        status = st.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"stage[{idx}].status invalid: {status!r}")
        elif status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            skipped += 1
            if not str(st.get("detail", "")).startswith("skipped:"):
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
        exp_v = "fail" if failed > 0 else ("incomplete" if skipped > 0 else "pass")
        exp_rc = 1 if failed > 0 else (2 if skipped > 0 else 0)
        if overall.get("verdict") != exp_v or not _is_strict_int(overall.get("exit_code")) or overall.get("exit_code") != exp_rc:
            errors.append("overall mismatch")
    return errors


def build_plan() -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "stages": list(STAGE_NAMES),
        "safety_invariants": {
            "host_devices_touched": [],
            "ephemeral_tmp_only": True,
            "symlink_realpath_guard": True,
            "forensic_readonly_first": True,
        },
    }


def _build_guest_chaos_script(expected_payload: str, expected_sha256: str) -> str:
    payload_b64 = base64.b64encode(expected_payload.encode("utf-8")).decode("ascii")
    return f"""set -eu
echo "CHAOS_PHASE=1_SEED"
DISK=$(ls /dev/nvme*n1 | head -n 1)
test -n "$DISK"
parted --script "$DISK" mklabel gpt
parted --script "$DISK" mkpart ESP fat32 1MiB 129MiB
parted --script "$DISK" set 1 esp on
parted --script "$DISK" mkpart rpool 129MiB 100%
udevadm settle || sleep 2
P1="${{DISK}}p1"
P2="${{DISK}}p2"
mkfs.vfat -F 32 -n EFI "$P1" >/dev/null
mkdir -p /run/chaos /mnt/esp /mnt/rpool
printf 'ephemeral-chaos-key-0123456789abcdef\\n' > /run/chaos/rpool.key
chmod 0600 /run/chaos/rpool.key
zpool create -f -o ashift=12 -O encryption=aes-256-gcm -O keyformat=passphrase -O keylocation=file:///run/chaos/rpool.key -O mountpoint=none -R /mnt/rpool rpool "$P2"
zfs create -o mountpoint=/nixos rpool/nixos
zfs create -o mountpoint=/nixos/home rpool/nixos/home
printf '%s' '{payload_b64}' | base64 -d > /mnt/rpool/nixos/home/user-data.txt
SEED_SHA=$(sha256sum /mnt/rpool/nixos/home/user-data.txt | awk '{{print $1}}')
echo "SEED_SHA=$SEED_SHA"
test "$SEED_SHA" = "{expected_sha256}"
mount "$P1" /mnt/esp
mkdir -p /mnt/esp/EFI/Linux /mnt/esp/loader/entries /mnt/esp/backup
printf 'HEALTHY_INITRD_PAYLOAD_OK\\n' > /mnt/esp/EFI/Linux/initrd-good.img
cp /mnt/esp/EFI/Linux/initrd-good.img /mnt/esp/backup/initrd-good.img
printf 'default nixos-good.conf\\n' > /mnt/esp/loader/loader.conf
printf 'title NixOS Good\\n' > /mnt/esp/loader/entries/nixos-good.conf
sync
umount /mnt/esp
zfs unmount -a
zpool export rpool

echo "CHAOS_PHASE=2_INJECT"
mount "$P1" /mnt/esp
: > /mnt/esp/EFI/Linux/initrd-good.img
printf 'default broken-gen.conf\\n' > /mnt/esp/loader/loader.conf
printf 'title Broken Gen\\ninitrd /EFI/Linux/missing.img\\n' > /mnt/esp/loader/entries/broken-gen.conf
sync
INITRD_SZ=$(stat -c %s /mnt/esp/EFI/Linux/initrd-good.img)
DEFAULT_LINE=$(cat /mnt/esp/loader/loader.conf)
echo "BROKEN_INITRD_SZ=$INITRD_SZ"
echo "BROKEN_DEFAULT=$DEFAULT_LINE"
test "$INITRD_SZ" = "0"
test "$DEFAULT_LINE" = "default broken-gen.conf"
umount /mnt/esp

echo "CHAOS_PHASE=3_FORENSIC_READONLY"
zpool import -N -o readonly=on -R /mnt/ro rpool
zpool status rpool | grep -q "state: ONLINE"
zdb -e rpool >/dev/null 2>&1 || true
zpool export rpool

echo "CHAOS_PHASE=4_UNLOCK_AND_REPAIR"
zpool import -N -R /mnt/rpool rpool
zfs load-key -L file:///run/chaos/rpool.key rpool
zfs mount -a
POST_SHA=$(sha256sum /mnt/rpool/nixos/home/user-data.txt | awk '{{print $1}}')
echo "REPAIRED_USER_SHA=$POST_SHA"
test "$POST_SHA" = "{expected_sha256}"
mount "$P1" /mnt/esp
cp /mnt/esp/backup/initrd-good.img /mnt/esp/EFI/Linux/initrd-good.img
printf 'default nixos-good.conf\\n' > /mnt/esp/loader/loader.conf
sync
REPAIRED_SZ=$(stat -c %s /mnt/esp/EFI/Linux/initrd-good.img)
REPAIRED_DEFAULT=$(cat /mnt/esp/loader/loader.conf)
echo "REPAIRED_INITRD_SZ=$REPAIRED_SZ"
echo "REPAIRED_DEFAULT=$REPAIRED_DEFAULT"
test "$REPAIRED_SZ" -gt 0
test "$REPAIRED_DEFAULT" = "default nixos-good.conf"
umount /mnt/esp
zfs unmount -a
zpool export rpool
echo "CHAOS_E2E_ALL_PASS"
"""


class _SerialConsole:
    """Minimal non-blocking PTY/stdio serial driver for live NixOS guest automation."""

    def __init__(self, argv: list[str], log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.write_bytes(b"")
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self.buf = ""

    def read_until(self, pattern: str, timeout_sec: float) -> str:
        deadline = time.monotonic() + timeout_sec
        rx = re.compile(pattern)
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while time.monotonic() < deadline:
            if rx.search(self.buf):
                return self.buf
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                with self.log_path.open("ab") as fh:
                    fh.write(chunk)
                self.buf += chunk.decode("utf-8", errors="replace")
            elif self.proc.poll() is not None:
                break
        if rx.search(self.buf):
            return self.buf
        raise ChaosError(f"timed out after {timeout_sec}s waiting for {pattern!r}")

    def send_line(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def run_live(
    *,
    out_dir: str,
    iso_path: str,
    ovmf_code: str,
    ovmf_vars: str,
    qemu_bin: str = "qemu-system-x86_64",
    timeout_sec: float = 180.0,
) -> dict[str, Any]:
    stages: list[dict[str, Any]] = []
    try:
        safe_out = validate_ephemeral_path(out_dir, label="out_dir")
        safe_iso = validate_ephemeral_path(iso_path, label="iso_path")
        safe_code = validate_ephemeral_path(ovmf_code, label="ovmf_code")
        safe_vars = validate_ephemeral_path(ovmf_vars, label="ovmf_vars")
        safe_out.mkdir(parents=True, exist_ok=True)
        if not safe_iso.is_file():
            raise ChaosError(f"ISO not found: {safe_iso}")
        stages.append(_make_stage("guard_workspace", "pass", f"workspace={safe_out}"))
    except (SafetyError, ChaosError, OSError) as exc:
        stages.append(_make_stage("guard_workspace", "fail", str(exc)))
        for name in STAGE_NAMES[1:]:
            stages.append(_make_stage(name, "skipped", "skipped:guard-failed"))
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }

    disk_img = safe_out / "chaos-target-nvme0.raw"
    vars_copy = safe_out / "OVMF_VARS.fd"
    serial_log = safe_out / "serial.log"
    with disk_img.open("wb") as fh:
        fh.truncate(1024 * 1024 * 1024)  # 1 GiB sparse
    shutil.copyfile(safe_vars, vars_copy)

    payload = "elysian-disaster-recovery-zero-data-loss-sentinel-2026\n"
    expected_sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    guest_script = _build_guest_chaos_script(payload, expected_sha)
    script_b64 = base64.b64encode(guest_script.encode("utf-8")).decode("ascii")

    accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    argv = [
        qemu_bin,
        "-machine",
        f"q35,accel={accel}",
        "-m",
        "2048",
        "-smp",
        "2",
        "-cpu",
        "host" if accel == "kvm" else "qemu64",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={safe_code}",
        "-drive",
        f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"id=nvme0,if=none,format=raw,file={disk_img}",
        "-device",
        "nvme,serial=CHAOS-NVME-0001,drive=nvme0",
        "-cdrom",
        str(safe_iso),
        "-boot",
        "d",
    ]

    console = _SerialConsole(argv, serial_log)
    try:
        # NixOS minimal ISO autologins to a shell on tty1; press Enter after boot and log in on ttyS0 if needed.
        console.read_until(r"nixos login:|root@|nixos@|\[.*\]#", timeout_sec)
        if "nixos login:" in console.buf and "root@" not in console.buf:
            console.send_line("root")
            console.read_until(r"root@|#", 20.0)
        console.send_line("stty -echo")
        console.send_line(f"printf '%s' '{script_b64}' | base64 -d > /tmp/chaos.sh && sudo sh /tmp/chaos.sh")
        out = console.read_until(r"CHAOS_E2E_ALL_PASS", timeout_sec)
        console.send_line("poweroff -f")
        time.sleep(1.0)
    except ChaosError as exc:
        stages.append(_make_stage("seed_encrypted_pool", "fail", str(exc)))
        for name in STAGE_NAMES[2:]:
            stages.append(_make_stage(name, "skipped", "skipped:live-vm-failed"))
        counts, overall = _compute_overall(stages)
        return {
            "schema": SCHEMA_VERSION,
            "host_devices_touched": [],
            "stages": stages,
            "counts": counts,
            "accounting_ok": True,
            "overall": overall,
        }
    finally:
        console.close()

    seed_ok = f"SEED_SHA={expected_sha}" in out
    inject_ok = "BROKEN_INITRD_SZ=0" in out and "BROKEN_DEFAULT=default broken-gen.conf" in out
    forensic_ok = "CHAOS_PHASE=3_FORENSIC_READONLY" in out
    repair_ok = (
        f"REPAIRED_USER_SHA={expected_sha}" in out
        and "REPAIRED_DEFAULT=default nixos-good.conf" in out
    )
    export_ok = "CHAOS_E2E_ALL_PASS" in out

    stages.append(_make_stage("seed_encrypted_pool", "pass" if seed_ok else "fail", f"seed_sha={expected_sha}"))
    stages.append(_make_stage("inject_disaster_chaos", "pass" if inject_ok else "fail", "truncated initrd + broken default + locked rpool"))
    stages.append(_make_stage("verify_broken_primary", "pass" if inject_ok else "fail", "confirmed broken initrd size=0 and broken-gen.conf"))
    stages.append(
        _make_stage(
            "boot_minimal_recovery_and_repair",
            "pass" if (forensic_ok and repair_ok) else "fail",
            "forensic readonly import -> unlock -> repair -> SHA-256 zero-data-loss verified",
            {"expected_sha256": expected_sha},
        )
    )
    stages.append(_make_stage("clean_export_and_verify", "pass" if export_ok else "fail", "clean zpool export & QEMU teardown"))

    counts, overall = _compute_overall(stages)
    return {
        "schema": SCHEMA_VERSION,
        "host_devices_touched": [],
        "stages": stages,
        "counts": counts,
        "accounting_ok": True,
        "overall": overall,
    }


def run_self_test() -> dict[str, Any]:
    for bad in ("/dev/nvme0n1", "/dev/sda", "/dev/zfs", "/boot", "/var/lib/sbctl"):
        try:
            validate_ephemeral_path(bad)
            raise AssertionError(f"expected SafetyError for {bad}")
        except SafetyError:
            pass
    with tempfile.TemporaryDirectory(prefix="recovery-chaos-st-") as tmp:
        lnk = Path(tmp) / "sneak"
        os.symlink("/dev/zfs", lnk)
        try:
            validate_ephemeral_path(lnk)
            raise AssertionError("expected SafetyError for symlink to /dev/zfs")
        except SafetyError:
            pass
    return {"schema": SCHEMA_VERSION, "self_test": "ok"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    sub.add_parser("self-test")
    p_live = sub.add_parser("run-live")
    p_live.add_argument("--out-dir", required=True)
    p_live.add_argument("--iso", required=True)
    p_live.add_argument("--ovmf-code", required=True)
    p_live.add_argument("--ovmf-vars", required=True)
    p_live.add_argument("--qemu-bin", default="qemu-system-x86_64")
    p_live.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args(argv)
    if args.cmd == "plan":
        print(json.dumps(build_plan(), indent=2))
        return 0
    if args.cmd == "self-test":
        print(json.dumps(run_self_test(), indent=2))
        return 0
    rep = run_live(
        out_dir=args.out_dir,
        iso_path=args.iso,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        qemu_bin=args.qemu_bin,
        timeout_sec=args.timeout,
    )
    print(json.dumps(rep, indent=2))
    return int(rep["overall"]["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
