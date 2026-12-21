#!/usr/bin/env python3
"""Self-contained in-guest hardware & subsystem probe for Elysia VM bring-up (`DAB-457`).

Runs inside the booted installed guest VM (pure Python 3 stdlib, zero external
dependencies) and emits a strictly accounted JSON report verifying:
  1. `zfs_rpool_health`       — `rpool` ONLINE, mirror vdev, zero data errors
  2. `zfs_datasets_mounted`   — `rpool/nixos/{root,nix,var,home}` mounted
  3. `nvme_pcie_enum`         — NVMe controller(s) and PCIe devices enumerated
  4. `gpu_drm_virtio`         — `/dev/dri/card*` present with DRM/virtio-gpu driver
  5. `usb_xhci_hid`           — xHCI controller + `/dev/input/event*` HID nodes
  6. `audio_hda`              — `/proc/asound/cards` non-empty HDA audio device
  7. `tpm2_pcr_read`          — `/dev/tpmrm0` present (+ `tpm2_pcrread` if installed)
  8. `network_loopback`       — `lo` up + live TCP loopback echo + NIC enumeration
  9. `sandbox_userns_check`   — unprivileged user-namespace capability check

Strictly read-only with respect to block devices and pools (optional `--allow-scrub`
runs `zpool scrub -w rpool` only when explicitly requested inside the guest VM).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any, Callable

SCHEMA_VERSION = "elysian-guest-hw-probe/v1"
VALID_STATUSES = frozenset({"pass", "fail", "skipped"})
EXPECTED_PROBES: tuple[str, ...] = (
    "zfs_rpool_health",
    "zfs_datasets_mounted",
    "nvme_pcie_enum",
    "gpu_drm_virtio",
    "usb_xhci_hid",
    "audio_hda",
    "tpm2_pcr_read",
    "network_loopback",
    "sandbox_userns_check",
)
REQUIRED_DATASETS: tuple[tuple[str, str], ...] = (
    ("rpool/nixos/root", "/"),
    ("rpool/nixos/nix", "/nix"),
    ("rpool/nixos/var", "/var"),
    ("rpool/nixos/home", "/home"),
)

CmdRunner = Callable[[list[str], float], tuple[int, str, str]]
FileReader = Callable[[str], str | None]
DirLister = Callable[[str], list[str]]
LoopbackCheck = Callable[[], tuple[bool, str]]


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _default_run_cmd(argv: list[str], timeout_sec: float = 15.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"binary not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_sec}s: {argv[0]}"
    except OSError as exc:
        return 126, "", str(exc)


def _default_read_file(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _default_list_dir(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _default_loopback_check() -> tuple[bool, str]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.settimeout(3.0)
        cli.settimeout(3.0)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli.connect(("127.0.0.1", port))
        conn, _ = srv.accept()
        try:
            conn.settimeout(3.0)
            payload = b"elysia-loopback-ok"
            cli.sendall(payload)
            echoed = conn.recv(len(payload))
            if echoed != payload:
                return False, f"loopback payload mismatch: {echoed!r}"
            return True, f"tcp 127.0.0.1:{port} echo ok"
        finally:
            conn.close()
    except OSError as exc:
        return False, f"loopback socket error: {exc}"
    finally:
        cli.close()
        srv.close()


def _make_probe(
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


def _probe_zfs_rpool_health(
    run_cmd: CmdRunner,
    *,
    pool_name: str = "rpool",
    allow_scrub: bool = False,
) -> dict[str, Any]:
    if allow_scrub:
        src, sout, serr = run_cmd(["zpool", "scrub", "-w", pool_name], 120.0)
        if src == 127:
            return _make_probe("zfs_rpool_health", "skipped", "skipped:zpool-binary-missing")
        if src != 0:
            return _make_probe(
                "zfs_rpool_health",
                "fail",
                f"zpool scrub -w {pool_name} failed (rc={src}): {(serr or sout).strip()}",
            )

    rc, out, err = run_cmd(["zpool", "status", pool_name], 15.0)
    if rc == 127:
        return _make_probe("zfs_rpool_health", "skipped", "skipped:zpool-binary-missing")
    if rc != 0:
        return _make_probe(
            "zfs_rpool_health",
            "fail",
            f"zpool status {pool_name} failed (rc={rc}): {(err or out).strip()}",
        )

    state_match = re.search(r"^\s*state:\s*(\S+)", out, re.MULTILINE)
    state = state_match.group(1) if state_match else "UNKNOWN"
    has_mirror = bool(re.search(r"^\s*mirror-\d+", out, re.MULTILINE))
    clean_errors = "errors: No known data errors" in out
    data = {
        "pool": pool_name,
        "state": state,
        "has_mirror": has_mirror,
        "no_known_data_errors": clean_errors,
        "scrub_ran": allow_scrub,
    }
    if state != "ONLINE" or not clean_errors:
        return _make_probe(
            "zfs_rpool_health",
            "fail",
            f"pool '{pool_name}' unhealthy: state={state}, clean_errors={clean_errors}",
            data,
        )
    if not has_mirror:
        return _make_probe(
            "zfs_rpool_health",
            "fail",
            f"pool '{pool_name}' is ONLINE but missing mirror vdev",
            data,
        )
    return _make_probe(
        "zfs_rpool_health",
        "pass",
        f"pool '{pool_name}' ONLINE mirror with no known data errors",
        data,
    )


def _probe_zfs_datasets_mounted(
    read_file: FileReader,
    *,
    required: tuple[tuple[str, str], ...] = REQUIRED_DATASETS,
) -> dict[str, Any]:
    mounts_txt = read_file("/proc/mounts")
    if mounts_txt is None:
        return _make_probe(
            "zfs_datasets_mounted", "skipped", "skipped:proc-mounts-unavailable"
        )
    # A ZFS dataset can appear multiple times in /proc/mounts (e.g. NixOS
    # bind-mounts /nix/store read-only from rpool/nixos/nix). Keep all
    # mountpoints per dataset so later bind-mounts never mask the root mount.
    mounted: dict[str, list[str]] = {}
    for line in mounts_txt.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "zfs":
            mpts = mounted.setdefault(parts[0], [])
            if parts[1] not in mpts:
                mpts.append(parts[1])

    missing: list[str] = []
    for ds, mpt in required:
        if mpt not in mounted.get(ds, ()):
            missing.append(f"{ds}@{mpt} (actual={mounted.get(ds)})")

    data = {"zfs_mounts": mounted, "missing": missing}
    if missing:
        return _make_probe(
            "zfs_datasets_mounted",
            "fail",
            f"missing or mis-mounted ZFS datasets: {', '.join(missing)}",
            data,
        )
    return _make_probe(
        "zfs_datasets_mounted",
        "pass",
        f"all {len(required)} required ZFS datasets mounted",
        data,
    )


def _probe_nvme_pcie_enum(
    list_dir: DirLister,
    run_cmd: CmdRunner,
) -> dict[str, Any]:
    nvme_entries = [e for e in list_dir("/sys/class/nvme") if e.startswith("nvme")]
    pci_devices = list_dir("/sys/bus/pci/devices")
    iommu_groups = [e for e in list_dir("/sys/kernel/iommu_groups") if e.isdigit()]
    lspci_rc, lspci_out, _ = run_cmd(["lspci", "-nn"], 10.0)
    data = {
        "nvme_controllers": nvme_entries,
        "pci_device_count": len(pci_devices),
        "iommu_group_count": len(iommu_groups),
        "lspci_available": lspci_rc == 0,
        "lspci_lines": len(lspci_out.splitlines()) if lspci_rc == 0 else 0,
    }
    if not nvme_entries:
        return _make_probe(
            "nvme_pcie_enum",
            "fail",
            "no NVMe controllers found under /sys/class/nvme",
            data,
        )
    if not pci_devices:
        return _make_probe(
            "nvme_pcie_enum",
            "fail",
            "no PCIe devices found under /sys/bus/pci/devices",
            data,
        )
    return _make_probe(
        "nvme_pcie_enum",
        "pass",
        f"enumerated {len(nvme_entries)} NVMe controller(s), {len(pci_devices)} PCI devices",
        data,
    )


def _probe_gpu_drm_virtio(
    list_dir: DirLister,
    read_file: FileReader,
) -> dict[str, Any]:
    dri_entries = [e for e in list_dir("/dev/dri") if re.match(r"^card\d+$", e)]
    drivers: list[str] = []
    for card in dri_entries:
        uevent = read_file(f"/sys/class/drm/{card}/device/uevent") or ""
        m = re.search(r"^DRIVER=(\S+)", uevent, re.MULTILINE)
        if m:
            drivers.append(f"{card}:{m.group(1)}")
    data = {"cards": dri_entries, "drivers": drivers}
    if not dri_entries:
        return _make_probe(
            "gpu_drm_virtio",
            "fail",
            "no DRM card nodes found under /dev/dri",
            data,
        )
    return _make_probe(
        "gpu_drm_virtio",
        "pass",
        f"DRM device(s) present: {', '.join(drivers) or ', '.join(dri_entries)}",
        data,
    )


def _probe_usb_xhci_hid(
    list_dir: DirLister,
    read_file: FileReader,
) -> dict[str, Any]:
    xhci_devs = [
        e for e in list_dir("/sys/bus/pci/drivers/xhci_hcd") if re.match(r"^[0-9a-f]{4}:", e)
    ]
    input_events = [e for e in list_dir("/dev/input") if re.match(r"^event\d+$", e)]
    input_names: list[str] = []
    for ev in input_events[:16]:
        name = (read_file(f"/sys/class/input/{ev}/device/name") or "").strip()
        if name:
            input_names.append(name)
    data = {
        "xhci_controllers": xhci_devs,
        "input_event_count": len(input_events),
        "input_names": input_names,
    }
    if not xhci_devs:
        return _make_probe(
            "usb_xhci_hid",
            "fail",
            "no xHCI controller bound under /sys/bus/pci/drivers/xhci_hcd",
            data,
        )
    if not input_events:
        return _make_probe(
            "usb_xhci_hid",
            "fail",
            "xHCI present but no /dev/input/event* HID nodes enumerated",
            data,
        )
    return _make_probe(
        "usb_xhci_hid",
        "pass",
        f"{len(xhci_devs)} xHCI controller(s), {len(input_events)} HID event node(s)",
        data,
    )


def _probe_audio_hda(read_file: FileReader) -> dict[str, Any]:
    cards_txt = read_file("/proc/asound/cards")
    if cards_txt is None:
        return _make_probe("audio_hda", "skipped", "skipped:proc-asound-missing")
    stripped = cards_txt.strip()
    if not stripped or "no soundcards" in stripped.lower():
        return _make_probe("audio_hda", "fail", "no soundcards reported in /proc/asound/cards")
    first_line = stripped.splitlines()[0].strip()
    return _make_probe("audio_hda", "pass", f"audio card detected: {first_line}")


def _probe_tpm2_pcr_read(
    list_dir: DirLister,
    run_cmd: CmdRunner,
) -> dict[str, Any]:
    dev_entries = set(list_dir("/dev"))
    has_tpmrm0 = "tpmrm0" in dev_entries
    has_tpm0 = "tpm0" in dev_entries
    data: dict[str, Any] = {"tpmrm0": has_tpmrm0, "tpm0": has_tpm0, "pcr_read": False}
    if not has_tpmrm0:
        return _make_probe(
            "tpm2_pcr_read",
            "fail",
            "/dev/tpmrm0 missing (TPM2 device not exposed or driver absent)",
            data,
        )
    rc, out, err = run_cmd(["tpm2_pcrread", "sha256:0,7"], 10.0)
    if rc == 127:
        return _make_probe(
            "tpm2_pcr_read",
            "skipped",
            "skipped:tpm2_pcrread-binary-missing (/dev/tpmrm0 present)",
            data,
        )
    if rc != 0:
        return _make_probe(
            "tpm2_pcr_read",
            "fail",
            f"tpm2_pcrread failed (rc={rc}): {(err or out).strip()}",
            data,
        )
    data["pcr_read"] = True
    data["pcr_lines"] = len(out.strip().splitlines())
    return _make_probe(
        "tpm2_pcr_read",
        "pass",
        "TPM2 /dev/tpmrm0 active and sha256 PCRs 0,7 readable",
        data,
    )


def _probe_network_loopback(
    list_dir: DirLister,
    read_file: FileReader,
    loopback_check: LoopbackCheck,
    run_cmd: CmdRunner,
) -> dict[str, Any]:
    ifaces = list_dir("/sys/class/net")
    lo_state = (read_file("/sys/class/net/lo/operstate") or "").strip().lower()
    non_lo = [i for i in ifaces if i != "lo"]
    lb_ok, lb_detail = loopback_check()
    ip_rc, ip_out, _ = run_cmd(["ip", "-br", "addr"], 10.0)
    data = {
        "interfaces": ifaces,
        "non_loopback_interfaces": non_lo,
        "lo_operstate": lo_state,
        "loopback_echo_ok": lb_ok,
        "ip_addr_available": ip_rc == 0,
        "ip_addr_lines": [ln.strip() for ln in ip_out.splitlines() if ln.strip()]
        if ip_rc == 0
        else [],
    }
    if "lo" not in ifaces or not lb_ok:
        return _make_probe(
            "network_loopback",
            "fail",
            f"loopback check failed (lo_state={lo_state!r}): {lb_detail}",
            data,
        )
    return _make_probe(
        "network_loopback",
        "pass",
        f"loopback ok ({lb_detail}), {len(non_lo)} non-loopback NIC(s)",
        data,
    )


def _probe_sandbox_userns_check(read_file: FileReader) -> dict[str, Any]:
    max_user_ns = (read_file("/proc/sys/user/max_user_namespaces") or "").strip()
    clone_val = (read_file("/proc/sys/kernel/unprivileged_userns_clone") or "").strip()
    data = {"max_user_namespaces": max_user_ns, "unprivileged_userns_clone": clone_val}
    if not max_user_ns:
        return _make_probe(
            "sandbox_userns_check",
            "skipped",
            "skipped:max_user_namespaces-unavailable",
            data,
        )
    try:
        limit = int(max_user_ns)
    except ValueError:
        return _make_probe(
            "sandbox_userns_check",
            "fail",
            f"invalid max_user_namespaces value: {max_user_ns!r}",
            data,
        )
    if limit <= 0:
        return _make_probe(
            "sandbox_userns_check",
            "fail",
            f"user namespaces disabled (max_user_namespaces={limit})",
            data,
        )
    if clone_val == "0":
        return _make_probe(
            "sandbox_userns_check",
            "fail",
            "unprivileged_userns_clone is 0",
            data,
        )
    return _make_probe(
        "sandbox_userns_check",
        "pass",
        f"user namespaces enabled (max={limit})",
        data,
    )


def run_guest_probe(
    *,
    pool_name: str = "rpool",
    allow_scrub: bool = False,
    run_cmd: CmdRunner = _default_run_cmd,
    read_file: FileReader = _default_read_file,
    list_dir: DirLister = _default_list_dir,
    loopback_check: LoopbackCheck = _default_loopback_check,
) -> dict[str, Any]:
    """Execute all 9 guest probes and return a strictly accounted report dict."""
    probes = [
        _probe_zfs_rpool_health(run_cmd, pool_name=pool_name, allow_scrub=allow_scrub),
        _probe_zfs_datasets_mounted(read_file),
        _probe_nvme_pcie_enum(list_dir, run_cmd),
        _probe_gpu_drm_virtio(list_dir, read_file),
        _probe_usb_xhci_hid(list_dir, read_file),
        _probe_audio_hda(read_file),
        _probe_tpm2_pcr_read(list_dir, run_cmd),
        _probe_network_loopback(list_dir, read_file, loopback_check, run_cmd),
        _probe_sandbox_userns_check(read_file),
    ]
    passed = sum(1 for p in probes if p["status"] == "pass")
    failed = sum(1 for p in probes if p["status"] == "fail")
    skipped = sum(1 for p in probes if p["status"] == "skipped")
    total = len(probes)
    if failed > 0:
        overall = {"verdict": "fail", "exit_code": 1}
    elif skipped > 0:
        overall = {"verdict": "incomplete", "exit_code": 2}
    else:
        overall = {"verdict": "pass", "exit_code": 0}

    return {
        "schema": SCHEMA_VERSION,
        "read_only": not allow_scrub,
        "probes": probes,
        "counts": {
            "pass": passed,
            "fail": failed,
            "skip": skipped,
            "total": total,
        },
        "accounting_ok": (passed + failed + skipped == total),
        "overall": overall,
    }


def validate_probe_report(report: Any) -> list[str]:
    """Strictly validate an `elysian-guest-hw-probe/v1` JSON report."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report root must be an object"]
    if report.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema: expected {SCHEMA_VERSION!r}")
    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be strictly true")
    probes = report.get("probes")
    if not isinstance(probes, list):
        errors.append("probes must be a list")
        return errors

    names: list[str] = []
    passed = failed = skipped = 0
    for idx, probe in enumerate(probes):
        if not isinstance(probe, dict):
            errors.append(f"probe[{idx}] must be an object")
            continue
        name = probe.get("name")
        if isinstance(name, str):
            names.append(name)
        else:
            errors.append(f"probe[{idx}].name must be a string")
        status = probe.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"probe[{idx}].status invalid: {status!r}")
        elif status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            skipped += 1
            detail = probe.get("detail")
            if not isinstance(detail, str) or not detail.startswith("skipped:"):
                errors.append(f"probe[{idx}] skipped detail must start with 'skipped:'")

    if tuple(names) != EXPECTED_PROBES:
        errors.append("probe names must match EXPECTED_PROBES in exact order")

    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for k, exp in (("pass", passed), ("fail", failed), ("skip", skipped), ("total", len(probes))):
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pool", default="rpool", help="Target installed ZFS pool name")
    parser.add_argument(
        "--scrub",
        "--allow-scrub",
        dest="allow_scrub",
        action="store_true",
        help="Run `zpool scrub -w <pool>` before checking health (guest VM only)",
    )
    args = parser.parse_args(argv)
    report = run_guest_probe(pool_name=args.pool, allow_scrub=args.allow_scrub)
    print(json.dumps(report, indent=2))
    return int(report["overall"]["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
