#!/usr/bin/env python3
"""Multi-lock scratch NVMe / USB torture & read-only `agents` probe harness.

Default mode is strictly read-only (`plan` / `--dry-run`) with zero disk writes.
No personal device serial numbers are ever embedded in this file; operators pass
target and protected serials at runtime via CLI flags or an external JSON manifest
stored outside version control.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from typing import Any

SCHEMA = "elysian-scratch-hw-torture/v1"
LLM_BENCH_SCHEMA = "elysian-gds-llm-bench/v1"
USB3_MIN_SPEED_MBPS = 5000
USB3_GEN2_SPEED_MBPS = 10000

FORBIDDEN_HOST_DIR_PREFIXES: tuple[str, ...] = (
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/sys/firmware/efi/efivars",
)
FORBIDDEN_SECRET_FRAGMENTS: tuple[str, ...] = (
    "/keys/",
    ".key",
    ".pem",
    ".pfx",
    ".p12",
    "id_rsa",
    "id_ed25519",
)

# Exact active OpenZFS feature sets matching Cyrene pool ground truth (#2384):
# 18 features on `agents` single-partition, + `large_dnode` (19) on `rpool`.
AGENTS_18_FEATURES: tuple[str, ...] = (
    "empty_bpobj",
    "lz4_compress",
    "spacemap_histogram",
    "enabled_txg",
    "hole_birth",
    "extensible_dataset",
    "embedded_data",
    "userobj_accounting",
    "encryption",
    "project_quota",
    "spacemap_v2",
    "log_spacemap",
    "zstd_compress",
    "zilsaxattr",
    "head_errlog",
    "block_cloning",
    "vdev_zaps_v2",
    "block_cloning_endian",
)
RPOOL_19_FEATURES: tuple[str, ...] = AGENTS_18_FEATURES + ("large_dnode",)

_POOL_MEMBER_RE = re.compile(r"(/dev/[^\s]+)")
_STAT_SECTORS_WRITTEN_INDEX = 6
_BY_ID_PREFIX = "/dev/disk/by-id/"


def _is_forbidden_host_path(path: str) -> bool:
    norm = path.rstrip("/") or "/"
    return any(norm == p or norm.startswith(p + "/") for p in FORBIDDEN_HOST_DIR_PREFIXES)


def _is_forbidden_secret_path(path: str) -> bool:
    low = path.lower()
    return any(frag in low for frag in FORBIDDEN_SECRET_FRAGMENTS)


def _is_same_or_child_block_dev(candidate: str, target: str) -> bool:
    """Return True if `candidate` is `target` or a partition child (e.g. p1 / 1)."""
    if candidate == target:
        return True
    if not candidate.startswith(target):
        return False
    suffix = candidate[len(target) :]
    return bool(re.fullmatch(r"p?\d+", suffix))


def _default_mount_reader() -> str:
    parts: list[str] = []
    proc_mounts = pathlib.Path("/proc/mounts")
    if proc_mounts.is_file():
        parts.append(proc_mounts.read_text(encoding="utf-8", errors="replace"))
    if shutil.which("findmnt"):
        proc = subprocess.run(
            ["findmnt", "-rn", "-o", "SOURCE"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"findmnt failed rc={proc.returncode}")
        parts.append(proc.stdout)
    return "\n".join(parts)


def _default_zpool_reader() -> str:
    if not shutil.which("zpool"):
        raise RuntimeError("zpool-binary-missing")
    proc = subprocess.run(
        ["zpool", "status", "-P"],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"zpool status -P failed rc={proc.returncode}")
    return proc.stdout


def _default_lsblk_field(device_path: str, field: str) -> str | None:
    if not shutil.which("lsblk"):
        return None
    proc = subprocess.run(
        ["lsblk", "-dn", "-o", field, device_path],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    return val or None


def read_block_stat_sectors_written(device_path: str, *, sys_block_root: pathlib.Path = pathlib.Path("/sys/block")) -> int | None:
    """Read Linux `/sys/block/<dev>/stat` field 6 (`sectors_written`)."""
    name = pathlib.Path(device_path).name
    # Strip trailing partition suffix when mapped from a partition node.
    candidates = [sys_block_root / name / "stat"]
    if not candidates[0].is_file():
        base = re.sub(r"p?\d+$", "", name)
        if base and base != name:
            candidates.append(sys_block_root / base / "stat")
    for stat_path in candidates:
        if stat_path.is_file():
            try:
                fields = stat_path.read_text(encoding="utf-8", errors="replace").split()
            except OSError:
                return None
            if len(fields) <= _STAT_SECTORS_WRITTEN_INDEX:
                return None
            try:
                val = int(fields[_STAT_SECTORS_WRITTEN_INDEX])
            except ValueError:
                return None
            return val if val >= 0 else None
    return None


def verify_ro_write_delta(pre_sectors: int | None, post_sectors: int | None) -> tuple[bool, str, int | None]:
    """Fail closed unless both counters are valid non-negative ints with delta == 0."""
    if pre_sectors is None or post_sectors is None:
        return False, "stat-unavailable", None
    if pre_sectors < 0 or post_sectors < 0:
        return False, "stat-negative", None
    delta = post_sectors - pre_sectors
    if delta != 0:
        return False, f"write-sector-delta-nonzero:{delta}", delta
    return True, "ok", 0


def validate_ro_qemu_argv(argv: list[str]) -> tuple[bool, list[str]]:
    """Ensure rendered QEMU command enforces `readonly=on,snapshot=on` with no overrides."""
    errors: list[str] = []
    joined = " ".join(argv)
    if "readonly=off" in joined:
        errors.append("forbidden-readonly-off")
    if "snapshot=off" in joined:
        errors.append("forbidden-snapshot-off")
    drive_vals = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-drive" and "id=agentsro" in argv[i + 1]]
    if len(drive_vals) != 1:
        errors.append("missing-or-duplicate-agentsro-drive")
    else:
        spec = drive_vals[0]
        if "readonly=on" not in spec:
            errors.append("missing-readonly-on")
        if "snapshot=on" not in spec:
            errors.append("missing-snapshot-on")
    return not errors, errors


def build_probe_agents_ro_argv(resolved_dev: str, *, qemu_bin: str = "qemu-system-x86_64", kernel_path: str | None = None, initrd_path: str | None = None) -> list[str]:
    """Build a strictly read-only, snapshot-isolated QEMU q35 probe command."""
    argv = [
        qemu_bin,
        "-machine",
        "q35,accel=kvm:tcg",
        "-cpu",
        "host",
        "-m",
        "2048",
        "-nographic",
        "-no-reboot",
        "-drive",
        f"if=none,id=agentsro,file={resolved_dev},format=raw,readonly=on,snapshot=on",
        "-device",
        "nvme,drive=agentsro,serial=ELYSIAN-RO-PROBE",
    ]
    if kernel_path:
        argv.extend(["-kernel", kernel_path])
    if initrd_path:
        argv.extend(["-initrd", initrd_path])
    return argv


def _extract_mounted_devices(raw_mounts: str) -> list[str]:
    devs: list[str] = []
    for line in raw_mounts.splitlines():
        line = line.strip()
        if not line:
            continue
        token = line.split()[0]
        if token.startswith("/dev/"):
            devs.append(token)
    return devs


def _extract_zpool_devices(raw_zpool: str) -> list[str]:
    return _POOL_MEMBER_RE.findall(raw_zpool)


def validate_target_device(
    device_by_id: str,
    *,
    expect_serial: str,
    confirm_wipe_serial: str,
    protected_serials: tuple[str, ...] = (),
    require_usb: bool = False,
    require_by_id: bool = True,
    realpath_fn: Callable[[str], str] = os.path.realpath,
    mount_reader: Callable[[], str] = _default_mount_reader,
    zpool_reader: Callable[[], str] = _default_zpool_reader,
    serial_reader: Callable[[str], str | None] | None = None,
    tran_reader: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Multi-lock fail-closed guard for scratch NVMe / USB destructive operations."""
    reasons: list[str] = []
    if not device_by_id or not device_by_id.strip():
        return {"ok": False, "resolved": "", "actual_serial": None, "transport": None, "reasons": ["missing-device-by-id"]}

    raw = device_by_id.strip()
    if _is_forbidden_secret_path(raw) or _is_forbidden_host_path(raw):
        return {"ok": False, "resolved": "", "actual_serial": None, "transport": None, "reasons": ["forbidden-host-path"]}

    if require_by_id and not raw.startswith(_BY_ID_PREFIX):
        reasons.append("device-must-use-by-id")

    resolved = realpath_fn(raw)
    if _is_forbidden_secret_path(resolved) or _is_forbidden_host_path(resolved):
        reasons.append("symlink-resolves-to-forbidden-host-path")
    if not resolved.startswith("/dev/"):
        reasons.append("resolved-path-not-under-dev")

    if not expect_serial or not expect_serial.strip():
        reasons.append("missing-expect-serial")
    if not confirm_wipe_serial or not confirm_wipe_serial.strip():
        reasons.append("missing-confirm-wipe-serial")
    if expect_serial and confirm_wipe_serial and expect_serial.strip() != confirm_wipe_serial.strip():
        reasons.append("expect-and-confirm-serial-mismatch")

    try:
        mounts_raw = mount_reader()
        for mdev in _extract_mounted_devices(mounts_raw):
            mres = realpath_fn(mdev)
            if _is_same_or_child_block_dev(mres, resolved) or _is_same_or_child_block_dev(mdev, resolved):
                reasons.append(f"device-mounted:{mdev}")
                break
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        reasons.append(f"mount-probe-failed:{type(exc).__name__}")

    try:
        zpool_raw = zpool_reader()
        for zdev in _extract_zpool_devices(zpool_raw):
            zres = realpath_fn(zdev)
            if _is_same_or_child_block_dev(zres, resolved) or _is_same_or_child_block_dev(zdev, resolved):
                reasons.append(f"active-zpool-member:{zdev}")
                break
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        reasons.append(f"zpool-probe-failed:{type(exc).__name__}")

    s_reader = serial_reader or (lambda p: _default_lsblk_field(p, "SERIAL"))
    actual_serial = s_reader(resolved)
    if not actual_serial or not actual_serial.strip():
        reasons.append("serial-unreadable")
    else:
        actual_norm = actual_serial.strip()
        protected_low = {s.strip().lower() for s in protected_serials if s and s.strip()}
        if actual_norm.lower() in protected_low:
            reasons.append("protected-serial-refused")
        if expect_serial and actual_norm != expect_serial.strip():
            reasons.append("actual-serial-mismatch")

    t_reader = tran_reader or (lambda p: _default_lsblk_field(p, "TRAN"))
    transport = t_reader(resolved)
    if require_usb:
        if not transport or transport.strip().lower() != "usb":
            reasons.append(f"non-usb-transport:{transport or 'unknown'}")

    return {
        "ok": not reasons,
        "device_by_id": raw,
        "resolved": resolved,
        "actual_serial": actual_serial.strip() if actual_serial else None,
        "transport": transport.strip().lower() if transport else None,
        "require_usb": require_usb,
        "reasons": reasons,
    }


def _feature_flags(features: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for feat in features:
        out.extend(["-o", f"feature@{feat}=enabled"])
    return out


def build_torture_plan(resolved_dev: str) -> list[dict[str, Any]]:
    """Build synthetic 2-partition rpool-mirror + 1-partition agents ZFS torture steps."""
    sep = "p" if resolved_dev[-1:].isdigit() else ""
    p1 = f"{resolved_dev}{sep}1"
    p2 = f"{resolved_dev}{sep}2"
    p3 = f"{resolved_dev}{sep}3"
    return [
        {
            "stage": "partition-scratch",
            "argv": ["sgdisk", "-Z", "-n1:0:+16G", "-n2:0:+16G", "-n3:0:+16G", resolved_dev],
        },
        {
            "stage": "rpool-19-create-mirror",
            "feature_count": len(RPOOL_19_FEATURES),
            "argv": ["zpool", "create", "-f", "-d", "-o", "ashift=12", "-o", "autotrim=on", *_feature_flags(RPOOL_19_FEATURES), "-O", "mountpoint=none", "elysia_scratch_rpool", "mirror", p1, p2],
            "features_reference": list(RPOOL_19_FEATURES),
        },
        {"stage": "rpool-19-scrub", "argv": ["zpool", "scrub", "-w", "elysia_scratch_rpool"]},
        {"stage": "rpool-19-zdb", "argv": ["zdb", "-bbb", "-cc", "elysia_scratch_rpool"]},
        {"stage": "rpool-19-powerloss-export", "argv": ["zpool", "export", "-f", "elysia_scratch_rpool"]},
        {"stage": "rpool-19-powerloss-import", "argv": ["zpool", "import", "-N", "-o", "readonly=off", "elysia_scratch_rpool"]},
        {"stage": "rpool-19-destroy", "argv": ["zpool", "destroy", "-f", "elysia_scratch_rpool"]},
        {
            "stage": "agents-18-create-single",
            "feature_count": len(AGENTS_18_FEATURES),
            "argv": ["zpool", "create", "-f", "-d", "-o", "ashift=12", *_feature_flags(AGENTS_18_FEATURES), "-O", "mountpoint=none", "elysia_scratch_agents", p3],
            "features_reference": list(AGENTS_18_FEATURES),
        },
        {"stage": "agents-18-scrub", "argv": ["zpool", "scrub", "-w", "elysia_scratch_agents"]},
        {"stage": "agents-18-zdb", "argv": ["zdb", "-bbb", "-cc", "elysia_scratch_agents"]},
        {"stage": "agents-18-powerloss-export", "argv": ["zpool", "export", "-f", "elysia_scratch_agents"]},
        {"stage": "agents-18-powerloss-import", "argv": ["zpool", "import", "-N", "-o", "readonly=off", "elysia_scratch_agents"]},
        {"stage": "agents-18-destroy", "argv": ["zpool", "destroy", "-f", "elysia_scratch_agents"]},
    ]


def _assert_safe_io_path(path_str: str, label: str) -> str:
    resolved = os.path.realpath(path_str)
    if (
        _is_forbidden_secret_path(path_str)
        or _is_forbidden_host_path(path_str)
        or _is_forbidden_secret_path(resolved)
        or _is_forbidden_host_path(resolved)
    ):
        raise ValueError(f"{label}-path-forbidden")
    return resolved


def _load_manifest(path_str: str | None) -> dict[str, Any]:
    if not path_str:
        return {}
    resolved = _assert_safe_io_path(path_str, "manifest")
    p = pathlib.Path(resolved)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest-must-be-object")
    return data


def _merge_protected(manifest: dict[str, Any], cli_vals: list[str]) -> tuple[str, ...]:
    vals: list[str] = []
    m_vals = manifest.get("protected_serials", [])
    if isinstance(m_vals, list):
        vals.extend(str(v) for v in m_vals)
    vals.extend(cli_vals)
    return tuple(vals)


def probe_usb_link_and_uas(
    sysfs_device_dir: pathlib.Path,
    *,
    max_depth: int = 8,
    stop_root: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Strictly read-only probe for USB 3.x link speed and `uas` driver binding.

    Walks up the sysfs parent chain (bounded by `max_depth` and optional `stop_root`)
    without performing any writes. Never recommends `pcie-p2p` for USB paths.
    """
    raw_str = str(sysfs_device_dir)
    if _is_forbidden_secret_path(raw_str) or _is_forbidden_host_path(raw_str):
        return {
            "ok": False,
            "speed_mbps": None,
            "usb3_ok": False,
            "gen2_10gbps": False,
            "driver": None,
            "driver_is_uas": False,
            "recommended_transport": "denied",
            "read_only": True,
            "writes_performed": 0,
            "reasons": ["forbidden-host-path"],
        }

    stop_resolved = stop_root.resolve() if stop_root is not None else None
    cur = sysfs_device_dir
    speed_mbps: int | None = None
    driver_name: str | None = None

    for _ in range(max_depth):
        if speed_mbps is None:
            speed_file = cur / "speed"
            if speed_file.is_file():
                try:
                    raw_speed = speed_file.read_text(encoding="utf-8", errors="replace").strip()
                    val = int(raw_speed)
                    if val > 0:
                        speed_mbps = val
                except (OSError, ValueError):
                    pass
        if driver_name is None:
            drv_link = cur / "driver"
            if drv_link.is_symlink():
                try:
                    target = os.readlink(drv_link)
                    base = pathlib.Path(target).name
                    if base:
                        driver_name = base
                except OSError:
                    pass
            elif (cur / "driver_name").is_file():
                try:
                    val_d = (cur / "driver_name").read_text(encoding="utf-8", errors="replace").strip()
                    if val_d:
                        driver_name = val_d
                except OSError:
                    pass
        if speed_mbps is not None and driver_name is not None:
            break
        parent = cur.parent
        if parent == cur:
            break
        if stop_resolved is not None:
            try:
                cur_res = cur.resolve()
                if cur_res == stop_resolved:
                    break
            except OSError:
                break
        cur = parent

    reasons: list[str] = []
    if speed_mbps is None:
        reasons.append("usb-speed-unreadable")
        usb3_ok = False
        gen2_10gbps = False
    else:
        usb3_ok = speed_mbps >= USB3_MIN_SPEED_MBPS
        gen2_10gbps = speed_mbps >= USB3_GEN2_SPEED_MBPS
        if not usb3_ok:
            reasons.append(f"usb-speed-below-5000:{speed_mbps}")

    if driver_name is None:
        reasons.append("usb-driver-unreadable")
        driver_is_uas = False
    else:
        driver_is_uas = driver_name == "uas"
        if not driver_is_uas:
            reasons.append(f"driver-not-uas:{driver_name}")

    recommended = "usb-uasp-staged" if (usb3_ok and driver_is_uas) else "cpu-staged"
    return {
        "ok": not reasons,
        "speed_mbps": speed_mbps,
        "usb3_ok": usb3_ok,
        "gen2_10gbps": gen2_10gbps,
        "driver": driver_name,
        "driver_is_uas": driver_is_uas,
        "recommended_transport": recommended,
        "read_only": True,
        "writes_performed": 0,
        "reasons": reasons,
    }


def build_llm_weight_bench_plan(
    resolved_dev: str,
    *,
    payload_bytes: int = 1024 * 1024 * 1024,
    transport: str = "usb-uasp-staged",
) -> dict[str, Any]:
    """Build a strictly read-only staged LLM weight-streaming benchmark schema."""
    valid_transports = ("pcie-p2p", "usb-uasp-staged", "cpu-staged")
    if transport not in valid_transports:
        raise ValueError(f"unsupported-transport:{transport}")
    if payload_bytes <= 0 or (payload_bytes % 4096) != 0:
        raise ValueError("payload-bytes-must-be-positive-4k-aligned")
    return {
        "schema": LLM_BENCH_SCHEMA,
        "device": resolved_dev,
        "transport": transport,
        "payload_bytes": payload_bytes,
        "read_only": True,
        "writes_performed": 0,
        "metrics": [
            "cold_load_ns",
            "moe_expert_fault_ns",
            "ttft_ns",
            "decode_tps_x100",
        ],
        "comparison_baselines": list(valid_transports),
    }


def cmd_plan() -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "mode": "plan",
        "dry_run": True,
        "writes_performed": 0,
        "hardcoded_serials": False,
        "commands": [
            {"name": "probe-agents-ro", "mutates": False, "guards": ["readonly=on,snapshot=on", "sectors_written_delta==0", "zpool status"]},
            {"name": "probe-usb-llm-bench", "mutates": False, "guards": ["read-only-sysfs", "usb-speed>=5000", "driver==uas", "no-pcie-p2p-over-usb"]},
            {"name": "torture-scratch", "mutates_with_execute": True, "guards": ["realpath", "by-id", "not-mounted", "not-active-zpool", "not-protected-serial", "exact-serial-confirm"]},
            {"name": "flash-liveusb", "mutates_with_execute": True, "guards": ["realpath", "by-id", "not-mounted", "not-active-zpool", "not-protected-serial", "exact-serial-confirm", "TRAN=usb"]},
        ],
    }


def cmd_self_test() -> dict[str, Any]:
    dev = "/dev/disk/by-id/nvme-SYNTHETIC-SCRATCH"
    ok_guard = validate_target_device(
        dev,
        expect_serial="SYNTH-0001",
        confirm_wipe_serial="SYNTH-0001",
        protected_serials=("PROTECT-9999",),
        realpath_fn=lambda p: "/dev/nvme9n1" if p == dev else p,
        mount_reader=lambda: "",
        zpool_reader=lambda: "",
        serial_reader=lambda _p: "SYNTH-0001",
        tran_reader=lambda _p: "nvme",
    )
    argv = build_probe_agents_ro_argv("/dev/nvme9n1")
    argv_ok, argv_errs = validate_ro_qemu_argv(argv)
    delta_ok, _, delta = verify_ro_write_delta(42, 42)
    plan = build_torture_plan("/dev/nvme9n1")
    ok = ok_guard["ok"] and argv_ok and delta_ok and delta == 0 and len(plan) == 13
    return {
        "schema": SCHEMA,
        "mode": "self-test",
        "scope": "synthetic-fixture",
        "dry_run": True,
        "writes_performed": 0,
        "ok": ok,
        "argv_errors": argv_errs,
        "torture_stages": len(plan),
    }


def _emit(payload: dict[str, Any], out: str | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out:
        resolved = _assert_safe_io_path(out, "out")
        p = pathlib.Path(resolved)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-lock scratch NVMe / USB torture and RO probe kit")
    sub = parser.add_subparsers(dest="command", required=False)

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--out", default=None)

    p_st = sub.add_parser("self-test")
    p_st.add_argument("--out", default=None)

    p_ro = sub.add_parser("probe-agents-ro")
    p_ro.add_argument("--device-by-id", required=True)
    p_ro.add_argument("--kernel", default=None)
    p_ro.add_argument("--initrd", default=None)
    p_ro.add_argument("--qemu-bin", default="qemu-system-x86_64")
    p_ro_mode = p_ro.add_mutually_exclusive_group()
    p_ro_mode.add_argument("--dry-run", action="store_true")
    p_ro_mode.add_argument("--execute", action="store_true")
    p_ro.add_argument("--out", default=None)

    p_usb = sub.add_parser("probe-usb-llm-bench")
    p_usb.add_argument("--sysfs-path", required=True)
    p_usb.add_argument("--device-by-id", default="/dev/null")
    p_usb.add_argument("--payload-bytes", type=int, default=1024 * 1024 * 1024)
    p_usb.add_argument("--dry-run", action="store_true", default=True)
    p_usb.add_argument("--out", default=None)

    for name in ("torture-scratch", "flash-liveusb"):
        p_t = sub.add_parser(name)
        p_t.add_argument("--manifest", default=None)
        p_t.add_argument("--device-by-id", default=None)
        p_t.add_argument("--expect-serial", default=None)
        p_t.add_argument("--i-confirm-wipe-serial", default=None)
        p_t.add_argument("--protected-serial", action="append", default=[])
        if name == "flash-liveusb":
            p_t.add_argument("--iso-path", default=None)
        p_t_mode = p_t.add_mutually_exclusive_group()
        p_t_mode.add_argument("--dry-run", action="store_true")
        p_t_mode.add_argument("--execute", action="store_true")
        p_t.add_argument("--out", default=None)

    args = parser.parse_args(argv)
    cmd = args.command or "plan"
    if cmd == "plan":
        _emit(cmd_plan(), getattr(args, "out", None))
        return 0
    if cmd == "self-test":
        payload = cmd_self_test()
        _emit(payload, args.out)
        return 0 if payload["ok"] else 1
    if cmd == "probe-usb-llm-bench":
        usb_probe = probe_usb_link_and_uas(pathlib.Path(args.sysfs_path))
        bench_plan: dict[str, Any] | None = None
        if usb_probe["recommended_transport"] != "denied":
            try:
                bench_plan = build_llm_weight_bench_plan(
                    args.device_by_id,
                    payload_bytes=args.payload_bytes,
                    transport=usb_probe["recommended_transport"],
                )
            except ValueError as exc:
                usb_probe["ok"] = False
                usb_probe["reasons"].append(str(exc))
        payload = {
            "schema": SCHEMA,
            "mode": cmd,
            "dry_run": True,
            "read_only": True,
            "writes_performed": 0,
            "usb_probe": usb_probe,
            "bench_plan": bench_plan,
            "ok": usb_probe["ok"],
        }
        _emit(payload, args.out)
        return 0 if payload["ok"] else 1
    if cmd == "probe-agents-ro":
        resolved = os.path.realpath(args.device_by_id)
        if _is_forbidden_host_path(args.device_by_id) or _is_forbidden_host_path(resolved):
            _emit({"schema": SCHEMA, "mode": cmd, "ok": False, "reasons": ["forbidden-host-path"]}, args.out)
            return 1
        qemu_argv = build_probe_agents_ro_argv(resolved, qemu_bin=args.qemu_bin, kernel_path=args.kernel, initrd_path=args.initrd)
        argv_ok, argv_errs = validate_ro_qemu_argv(qemu_argv)
        pre_stat = read_block_stat_sectors_written(resolved)
        payload: dict[str, Any] = {
            "schema": SCHEMA,
            "mode": cmd,
            "dry_run": not args.execute,
            "resolved": resolved,
            "qemu_argv": qemu_argv,
            "argv_valid": argv_ok,
            "argv_errors": argv_errs,
            "pre_sectors_written": pre_stat,
            "zpool_status_argv": ["zpool", "status"],
            "writes_performed": 0,
        }
        if not argv_ok:
            payload["ok"] = False
            _emit(payload, args.out)
            return 1
        if not args.execute:
            payload["ok"] = True
            _emit(payload, args.out)
            return 0
        # Live execution only runs QEMU with verified readonly=on,snapshot=on.
        try:
            proc = subprocess.run(qemu_argv, check=False, timeout=300)
            qemu_rc: int | None = proc.returncode
        except subprocess.TimeoutExpired:
            qemu_rc = None
        post_stat = read_block_stat_sectors_written(resolved)
        delta_ok, delta_reason, delta = verify_ro_write_delta(pre_stat, post_stat)
        zpool_rc: int | None = None
        if shutil.which("zpool"):
            try:
                zp = subprocess.run(["zpool", "status"], check=False, capture_output=True, text=True, timeout=10)
                zpool_rc = zp.returncode
            except (OSError, subprocess.SubprocessError):
                zpool_rc = -1
        payload.update(
            {
                "qemu_rc": qemu_rc,
                "zpool_status_rc": zpool_rc,
                "post_sectors_written": post_stat,
                "sectors_written_delta": delta,
                "delta_status": delta_reason,
                "ok": qemu_rc == 0 and delta_ok and (zpool_rc in (None, 0)),
            }
        )
        _emit(payload, args.out)
        return 0 if payload["ok"] else 1

    try:
        manifest = _load_manifest(args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _emit({"schema": SCHEMA, "mode": cmd, "ok": False, "reasons": [f"manifest-error:{type(exc).__name__}"]}, args.out)
        return 1

    device_by_id = args.device_by_id or str(manifest.get("device_by_id", ""))
    expect_serial = args.expect_serial or str(manifest.get("expect_serial", ""))
    confirm_serial = args.i_confirm_wipe_serial or ""
    protected = _merge_protected(manifest, args.protected_serial)
    require_usb = cmd == "flash-liveusb"

    guard = validate_target_device(
        device_by_id,
        expect_serial=expect_serial,
        confirm_wipe_serial=confirm_serial,
        protected_serials=protected,
        require_usb=require_usb,
    )
    payload = {
        "schema": SCHEMA,
        "mode": cmd,
        "dry_run": not args.execute,
        "writes_performed": 0,
        "guard": guard,
        "ok": guard["ok"],
    }
    if cmd == "torture-scratch":
        payload["steps"] = build_torture_plan(guard["resolved"]) if guard["ok"] else []
    else:
        iso_path = args.iso_path or str(manifest.get("iso_path", ""))
        iso_resolved = os.path.realpath(iso_path) if iso_path else ""
        iso_ok = (
            bool(iso_path)
            and not _is_forbidden_secret_path(iso_path)
            and not _is_forbidden_host_path(iso_path)
            and not _is_forbidden_secret_path(iso_resolved)
            and not _is_forbidden_host_path(iso_resolved)
        )
        payload["iso_path"] = iso_path
        payload["iso_valid"] = iso_ok
        payload["steps"] = (
            [{"stage": "dd-liveusb", "argv": ["dd", f"if={iso_resolved}", f"of={guard['resolved']}", "bs=4M", "conv=fsync", "status=progress"]}]
            if guard["ok"] and iso_ok
            else []
        )
        payload["ok"] = guard["ok"] and iso_ok

    if not payload["ok"]:
        _emit(payload, args.out)
        return 1
    if not args.execute:
        _emit(payload, args.out)
        return 0

    for step in payload["steps"]:
        try:
            proc = subprocess.run(step["argv"], check=False, timeout=1800)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            payload["ok"] = False
            payload["failed_stage"] = step["stage"]
            payload["failed_reason"] = "timeout"
            _emit(payload, args.out)
            return 1
        if rc != 0:
            payload["ok"] = False
            payload["failed_stage"] = step["stage"]
            payload["failed_rc"] = rc
            _emit(payload, args.out)
            return 1
    _emit(payload, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
