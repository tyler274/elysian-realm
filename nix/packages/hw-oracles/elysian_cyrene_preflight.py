#!/usr/bin/env python3
"""Strictly read-only Cyrene bare-metal pre-flight audit and crash-bundle collector.

Never modifies host state, boot entries, efivars, disks, or `/var/lib/sbctl`.
Never reads private keys, certificates, or tokens.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import time
from typing import Any

SCHEMA = "elysian-cyrene-preflight/v1"
CRASH_BUNDLE_SCHEMA = "elysian-crash-bundle/v1"
INCOMPLETE_EXIT = 2

GATES: tuple[dict[str, str], ...] = (
    {"id": "cpu-zen5-9950x3d", "requirement": "AMD Ryzen 9 9950X3D (Zen 5, 16C/32T)"},
    {"id": "chipset-x870e-dmi", "requirement": "Motherboard / BIOS DMI inventory (X870E class)"},
    {"id": "gpu-nvidia-amd-pci", "requirement": "NVIDIA dGPU (RTX 5090 ref / RTX 4090) and optional AMD 610M iGPU"},
    {"id": "nic-rtl8126-5gbe", "requirement": "Realtek RTL8126 5GbE (10ec:8126) PCIe NIC"},
    {"id": "storage-nvme", "requirement": "NVMe controller inventory (read-only sysfs)"},
    {"id": "secure-boot-state", "requirement": "UEFI SecureBoot efivar status (read-only)"},
    {"id": "sbctl-dir-metadata", "requirement": "Presence check of /var/lib/sbctl (metadata only; zero key reads)"},
    {"id": "tpm2-device", "requirement": "TPM2 resource manager (/dev/tpmrm0 or /sys/class/tpm/tpm0)"},
    {"id": "iommu-amd-vi", "requirement": "AMD-Vi IOMMU groups active"},
    {"id": "zfs-rpool-readonly", "requirement": "Read-only ZFS rpool health check (`zpool status -x rpool`)"},
    {"id": "pstore-crash-logs", "requirement": "pstore crash-log directory readability and count"},
    {"id": "kernel-cmdline-readonly", "requirement": "Active kernel cmdline security/platform parameters"},
)

FORBIDDEN_KEY_FRAGMENTS = ("/keys/", ".key", ".pem", ".pfx", ".p12", "id_rsa", "id_ed25519")


def _read_text(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _account(results: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"pass": 0, "fail": 0, "skipped": 0}
    for row in results:
        st = row.get("status", "")
        if st == "pass":
            counts["pass"] += 1
        elif st == "fail":
            counts["fail"] += 1
        elif st.startswith("skipped"):
            counts["skipped"] += 1
    total = len(GATES)
    ok = len(results) == total and sum(counts.values()) == total
    verdict = "fail" if counts["fail"] else ("incomplete" if counts["skipped"] or not ok else "pass")
    return {"summary": counts, "accounting_ok": ok, "overall": {"verdict": verdict, "total": total}}


def _iter_dir_safe(path: pathlib.Path) -> tuple[list[pathlib.Path], str]:
    try:
        if not path.is_dir():
            return [], "absent"
        return sorted(path.iterdir()), "ok"
    except OSError:
        return [], "unreadable"


def _scan_pci(pci_dir: pathlib.Path) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    entries, state = _iter_dir_safe(pci_dir)
    if state != "ok":
        return found
    for entry in entries:
        vendor = _read_text(entry / "vendor")
        device = _read_text(entry / "device")
        cls = _read_text(entry / "class")
        if vendor and device:
            found.append({"bdf": entry.name, "vendor": vendor.lower(), "device": device.lower(), "class": (cls or "").lower()})
    return found


def _read_secure_boot(efivars_dir: pathlib.Path) -> str:
    entries, state = _iter_dir_safe(efivars_dir)
    if state == "absent":
        return "unavailable"
    if state == "unreadable":
        return "unreadable"
    for entry in entries:
        if entry.name.startswith("SecureBoot-"):
            try:
                raw = entry.read_bytes()
            except OSError:
                return "unreadable"
            # UEFI efivarfs prefixes 4 attribute bytes before the 1-byte value.
            if len(raw) >= 5:
                return "enabled" if raw[4] == 1 else "disabled"
            return "malformed"
    return "absent"


def run_audit(
    *,
    root: pathlib.Path = pathlib.Path("/"),
    use_sprout_default: bool = False,
    run_zpool: bool = True,
) -> dict[str, Any]:
    """Perform a strictly read-only audit against `root` (injectable for tests)."""
    proc_cpuinfo = _read_text(root / "proc/cpuinfo") or ""
    proc_cmdline = _read_text(root / "proc/cmdline") or ""
    board_vendor = _read_text(root / "sys/class/dmi/id/board_vendor") or "unknown"
    board_name = _read_text(root / "sys/class/dmi/id/board_name") or "unknown"
    bios_ver = _read_text(root / "sys/class/dmi/id/bios_version") or "unknown"
    pci_devs = _scan_pci(root / "sys/bus/pci/devices")
    sb_state = _read_secure_boot(root / "sys/firmware/efi/efivars")

    # Metadata-only check: NEVER opens anything under /var/lib/sbctl/keys.
    sbctl_dir = root / "var/lib/sbctl"
    sbctl_exists = sbctl_dir.is_dir()

    tpm_present = (root / "dev/tpmrm0").exists() or (root / "sys/class/tpm/tpm0").exists()

    iommu_entries, _ = _iter_dir_safe(root / "sys/kernel/iommu_groups")
    iommu_count = len(iommu_entries)

    nvme_entries, _ = _iter_dir_safe(root / "sys/class/nvme")
    nvme_models = [_read_text(entry / "model") or entry.name for entry in nvme_entries]

    pstore_entries, pstore_state = _iter_dir_safe(root / "sys/fs/pstore")
    pstore_files = [p.name for p in pstore_entries]

    nvidia_gpus = [d for d in pci_devs if d["vendor"] == "0x10de" and d["class"].startswith("0x03")]
    amd_igpus = [d for d in pci_devs if d["vendor"] == "0x1002" and d["device"] == "0x13c0"]
    rtl8126 = [d for d in pci_devs if d["vendor"] == "0x10ec" and d["device"] == "0x8126"]

    zpool_status = "skipped:disabled"
    if run_zpool and shutil.which("zpool"):
        try:
            proc = subprocess.run(
                ["zpool", "status", "-x", "rpool"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            out = (proc.stdout or proc.stderr).strip()
            zpool_status = "pass" if proc.returncode == 0 and "healthy" in out.lower() else f"warn:{out[:80]}"
        except (OSError, subprocess.SubprocessError) as exc:
            zpool_status = f"skipped:{type(exc).__name__}"
    elif run_zpool:
        zpool_status = "skipped:zpool-not-found"

    has_9950x3d = "9950X3D" in proc_cpuinfo
    results = [
        {
            "id": "cpu-zen5-9950x3d",
            "status": "pass" if has_9950x3d else "skipped:cpu-not-9950x3d",
            "detail": "9950X3D detected" if has_9950x3d else "host CPU is not Ryzen 9 9950X3D",
        },
        {
            "id": "chipset-x870e-dmi",
            "status": "pass" if board_name != "unknown" else "skipped:dmi-unavailable",
            "detail": f"{board_vendor} {board_name} BIOS={bios_ver}",
        },
        {
            "id": "gpu-nvidia-amd-pci",
            "status": "pass" if nvidia_gpus else "skipped:nvidia-absent",
            "detail": f"nvidia={[d['bdf'] + ':' + d['device'] for d in nvidia_gpus]} amd_610m={[d['bdf'] for d in amd_igpus]}",
        },
        {
            "id": "nic-rtl8126-5gbe",
            "status": "pass" if rtl8126 else "skipped:rtl8126-absent",
            "detail": f"rtl8126={[d['bdf'] for d in rtl8126]}",
        },
        {
            "id": "storage-nvme",
            "status": "pass" if nvme_models else "skipped:nvme-absent",
            "detail": f"count={len(nvme_models)} models={nvme_models}",
        },
        {
            "id": "secure-boot-state",
            "status": "pass" if sb_state == "enabled" else f"skipped:secure-boot-{sb_state}",
            "detail": f"SecureBoot={sb_state}",
        },
        {
            "id": "sbctl-dir-metadata",
            "status": "pass" if sbctl_exists else "skipped:sbctl-dir-absent",
            "detail": f"exists={sbctl_exists} (metadata-only; zero key material read)",
        },
        {
            "id": "tpm2-device",
            "status": "pass" if tpm_present else "skipped:tpm2-absent",
            "detail": f"tpm_present={tpm_present}",
        },
        {
            "id": "iommu-amd-vi",
            "status": "pass" if iommu_count > 0 else "skipped:iommu-inactive",
            "detail": f"iommu_groups={iommu_count}",
        },
        {
            "id": "zfs-rpool-readonly",
            "status": "pass" if zpool_status == "pass" else (zpool_status if zpool_status.startswith("skipped:") else "fail"),
            "detail": zpool_status,
        },
        {
            "id": "pstore-crash-logs",
            "status": "pass" if pstore_state == "ok" else f"skipped:pstore-{pstore_state}",
            "detail": f"state={pstore_state} entries={len(pstore_files)}",
        },
        {
            "id": "kernel-cmdline-readonly",
            "status": "pass" if proc_cmdline else "skipped:cmdline-unavailable",
            "detail": f"has_amd_pstate={'amd_pstate' in proc_cmdline} has_amd_iommu={'amd_iommu' in proc_cmdline} has_lockdown={'lockdown=' in proc_cmdline}",
        },
    ]

    safety_ok = not use_sprout_default
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": "audit",
        "read_only": True,
        "mutated_paths": [],
        "secrets_read": False,
        "host_arch": platform.machine(),
        "use_sprout_default": use_sprout_default,
        "safety_gate_ok": safety_ok,
        "results": results,
    }
    payload.update(_account(results))
    if not safety_ok:
        payload["overall"]["verdict"] = "fail"
    return payload


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_forbidden_secret_path(path: pathlib.Path) -> bool:
    s = str(path).lower()
    return any(frag in s for frag in FORBIDDEN_KEY_FRAGMENTS)


def collect_crash_bundle(
    out_dir: pathlib.Path,
    *,
    pstore_dir: pathlib.Path | None = None,
    serial_file: pathlib.Path | None = None,
    netconsole_file: pathlib.Path | None = None,
    dmesg_file: pathlib.Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Collect crash-diagnostic logs into `out_dir` with SHA-256 manifest.

    Refuses symlinks and any path resembling key/certificate material.
    """
    candidates: list[tuple[str, pathlib.Path]] = []
    rejected: list[dict[str, str]] = []
    if pstore_dir is not None:
        pstore_entries, pstore_state = _iter_dir_safe(pstore_dir)
        if pstore_state == "unreadable":
            rejected.append({"source": str(pstore_dir), "reason": "unreadable-directory"})
        else:
            for entry in pstore_entries:
                candidates.append((f"pstore/{entry.name}", entry))
    for label, path in (
        ("serial.log", serial_file),
        ("netconsole.log", netconsole_file),
        ("dmesg.log", dmesg_file),
    ):
        if path is not None:
            candidates.append((label, path))

    entries: list[dict[str, Any]] = []
    for rel_name, src in candidates:
        if _is_forbidden_secret_path(src):
            rejected.append({"source": str(src), "reason": "forbidden-secret-path"})
            continue
        if src.is_symlink():
            rejected.append({"source": str(src), "reason": "symlink-refused"})
            continue
        if not src.is_file():
            rejected.append({"source": str(src), "reason": "not-a-regular-file"})
            continue
        try:
            digest = _sha256_file(src)
            size = src.stat().st_size
            if not dry_run:
                dst = out_dir / rel_name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        except OSError:
            rejected.append({"source": str(src), "reason": "unreadable"})
            continue
        entries.append({"name": rel_name, "size_bytes": size, "sha256": digest})

    manifest = {
        "schema": CRASH_BUNDLE_SCHEMA,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dry_run": dry_run,
        "read_only_sources": True,
        "secrets_read": False,
        "files": entries,
        "rejected": rejected,
    }
    if not dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def cmd_self_test() -> dict[str, Any]:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "proc").mkdir()
        (root / "proc/cpuinfo").write_text("model name\t: AMD Ryzen 9 9950X3D 16-Core Processor\n", encoding="utf-8")
        (root / "proc/cmdline").write_text("amd_pstate=active amd_iommu=on lockdown=integrity\n", encoding="utf-8")
        (root / "sys/class/dmi/id").mkdir(parents=True)
        (root / "sys/class/dmi/id/board_vendor").write_text("ASRock\n", encoding="utf-8")
        (root / "sys/class/dmi/id/board_name").write_text("X870E Taichi\n", encoding="utf-8")
        (root / "sys/class/dmi/id/bios_version").write_text("3.20\n", encoding="utf-8")
        audit = run_audit(root=root, use_sprout_default=False, run_zpool=False)

        log_src = root / "serial.log"
        log_src.write_text("Elysia boot ok\n", encoding="utf-8")
        bundle = collect_crash_bundle(root / "bundle", serial_file=log_src, dry_run=True)

        ok = (
            audit["read_only"] is True
            and audit["secrets_read"] is False
            and audit["accounting_ok"] is True
            and audit["safety_gate_ok"] is True
            and len(bundle["files"]) == 1
            and bundle["dry_run"] is True
        )
    return {
        "schema": SCHEMA,
        "mode": "self-test",
        "scope": "synthetic-fixture",
        "ok": ok,
        "audit_summary": audit["summary"],
        "bundle_files": len(bundle["files"]),
    }


def _emit(payload: dict[str, Any], out: str | None, quiet: bool) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out:
        p = pathlib.Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if not quiet:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Cyrene bare-metal pre-flight kit")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("inventory")
    p_inv.add_argument("--out", default=None)
    p_inv.add_argument("--quiet", action="store_true")

    p_st = sub.add_parser("self-test")
    p_st.add_argument("--out", default=None)
    p_st.add_argument("--quiet", action="store_true")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("--root", default="/")
    p_aud.add_argument("--use-sprout-default", choices=("true", "false"), default="false")
    p_aud.add_argument("--no-zpool", action="store_true")
    p_aud.add_argument("--out", default=None)
    p_aud.add_argument("--quiet", action="store_true")

    p_col = sub.add_parser("collect-crash-bundle")
    p_col.add_argument("--out-dir", required=True)
    p_col.add_argument("--pstore-dir", default="/sys/fs/pstore")
    p_col.add_argument("--serial-file", default=None)
    p_col.add_argument("--netconsole-file", default=None)
    p_col.add_argument("--dmesg-file", default=None)
    p_col.add_argument("--dry-run", action="store_true")
    p_col.add_argument("--quiet", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "inventory":
        payload = {"schema": SCHEMA, "mode": "inventory", "read_only": True, "gate_count": len(GATES), "gates": list(GATES)}
        _emit(payload, args.out, args.quiet)
        return 0
    if args.command == "self-test":
        payload = cmd_self_test()
        _emit(payload, args.out, args.quiet)
        return 0 if payload["ok"] else 1
    if args.command == "audit":
        payload = run_audit(
            root=pathlib.Path(args.root),
            use_sprout_default=args.use_sprout_default == "true",
            run_zpool=not args.no_zpool,
        )
        _emit(payload, args.out, args.quiet)
        verdict = payload["overall"]["verdict"]
        return 0 if verdict == "pass" else (INCOMPLETE_EXIT if verdict == "incomplete" else 1)
    payload = collect_crash_bundle(
        pathlib.Path(args.out_dir),
        pstore_dir=pathlib.Path(args.pstore_dir) if args.pstore_dir else None,
        serial_file=pathlib.Path(args.serial_file) if args.serial_file else None,
        netconsole_file=pathlib.Path(args.netconsole_file) if args.netconsole_file else None,
        dmesg_file=pathlib.Path(args.dmesg_file) if args.dmesg_file else None,
        dry_run=args.dry_run,
    )
    _emit(payload, None, args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
