#!/usr/bin/env python3
"""Read-only Stage 4B bring-up oracle for Lenovo ThinkPad P16 Gen 2 (21FA002TUS).

Probes CPU hybrid topology (i7-13700HX 8P+8E HWP/ITMT/HFI), DDR5 memory, hybrid
Intel UHD + NVIDIA RTX 2000 Ada Laptop GPUs (PRIME offload/sync, GSP-RM, CUDA
readiness notes), dual M.2 PCIe 4.0 x4 NVMe, Intel Wi-Fi 6E AX211 + BT 5.3,
dual Thunderbolt 4 / USB4 + SD Express 7.0, Realtek ALC3306 HDA, FHD+IR UVC,
94Wh battery + S0ix (s2idle) + ThinkPad EC, and 16" WQXGA 2560x1600 165Hz HiDPI
scaling.

Safety guarantees:
- Strictly read-only (`read_only: true`, `mutated_paths: []`).
- Never reads serial numbers, UUIDs, or private key material (`secrets_read: false`).
- Rejects symlinks and forbidden secret paths on file inputs and outputs.
- Reports honest `skipped:<reason>` verdicts with `accounting_ok: true` and
  exit code `2` when target hardware or privileged telemetry is unavailable.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import platform
import re
import shutil
import sys
import tempfile
from typing import Any

SCHEMA = "elysian-thinkpad-p16-oracle/v1"
PROFILE = "thinkpad-p16-gen2"
SKU = "21FA002TUS"
ARCH = "x86_64-linux"
INCOMPLETE_EXIT = 2

EXPECTED_VENDOR = "LENOVO"
EXPECTED_PRODUCT_TOKENS = ("21FA", "ThinkPad P16 Gen 2")
EXPECTED_CPU_TOKEN = "13700HX"
EXPECTED_LOGICAL_CPUS = 24
EXPECTED_MIN_MEM_KIB = 30 * 1024 * 1024
EXPECTED_INTEL_PCI_SLOT = "0000:00:02.0"
EXPECTED_NVIDIA_PCI_SLOT = "0000:01:00.0"
EXPECTED_NVME_COUNT = 2
EXPECTED_TB4_DOMAINS = 2
EXPECTED_MIN_BATTERY_UWH = 85_000_000
EXPECTED_DISPLAY_MODE = "2560x1600"
EXPECTED_DISPLAY_DIAGONAL_IN = 16.0
EXPECTED_DISPLAY_REFRESH_HZ = 165

FORBIDDEN_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "sbctl/keys",
    "private",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/etc/shadow",
    "gshadow",
    "authorized_keys",
)

FORBIDDEN_SECRET_SUFFIXES: tuple[str, ...] = (
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
    ".kdbx",
)

HARDWARE_MANIFEST: dict[str, Any] = {
    "profile": PROFILE,
    "sku": SKU,
    "arch": ARCH,
    "cpu": {
        "model": "Intel Core i7-13700HX",
        "topology": "8P+8E / 24T",
        "features": ["HWP", "ITMT", "HFI"],
        "notes": "ITMT/HFI ranking activates via intel_pstate=active and ACPI _CPC.",
    },
    "memory": "32GB DDR5-5600 (4 SO-DIMM slots)",
    "gpu": {
        "igpu": {
            "model": "Intel UHD Graphics (Raptor Lake)",
            "driver": "drm-intel / i915",
            "pci_slot": EXPECTED_INTEL_PCI_SLOT,
            "bus_id": "PCI:0:2:0",
        },
        "dgpu": {
            "model": "NVIDIA RTX 2000 Ada Laptop 8GB GDDR6",
            "driver": "nvidia-open (GSP-RM + CUDA)",
            "pci_slot": EXPECTED_NVIDIA_PCI_SLOT,
            "bus_id": "PCI:1:0:0",
        },
        "prime_modes": ["offload", "sync"],
    },
    "display": {
        "size_in": EXPECTED_DISPLAY_DIAGONAL_IN,
        "resolution": EXPECTED_DISPLAY_MODE,
        "refresh_hz": EXPECTED_DISPLAY_REFRESH_HZ,
        "panel": "IPS WQXGA",
    },
    "storage": {
        "layout": "dual M.2 PCIe 4.0x4 NVMe",
        "opal2": True,
    },
    "network": {
        "wifi": "Intel Wi-Fi 6E AX211 (iwlwifi)",
        "bluetooth": "Bluetooth 5.3 (btusb)",
    },
    "ports": [
        "2x Thunderbolt 4 / USB4 (bolt)",
        "SD Express 7.0 reader (rtsx_pci_sdmmc)",
    ],
    "audio": "Realtek ALC3306 HDA",
    "camera": "FHD + IR UVC",
    "power": {
        "battery_wh": 94,
        "sleep": "S0ix Modern Standby (s2idle)",
        "ec_driver": "thinkpad_acpi",
    },
}

GATES: tuple[dict[str, str], ...] = (
    {
        "id": "dmi-thinkpad-p16-gen2",
        "subsystem": "platform",
        "requirement": "LENOVO ThinkPad P16 Gen 2 (SKU 21FA002TUS) DMI identity",
    },
    {
        "id": "cpu-i7-13700hx-topology",
        "subsystem": "cpu",
        "requirement": "Intel Core i7-13700HX (8P+8E, 24T) with intel_pstate=active, HWP, ITMT/HFI",
    },
    {
        "id": "memory-ddr5-5600",
        "subsystem": "memory",
        "requirement": "32GB DDR5-5600 (4 SO-DIMM slots)",
    },
    {
        "id": "gpu-intel-uhd-igpu",
        "subsystem": "gpu-igpu",
        "requirement": "Intel UHD Raptor Lake iGPU at 0000:00:02.0 (i915/xe + DRM node)",
    },
    {
        "id": "gpu-nvidia-rtx2000-ada-dgpu",
        "subsystem": "gpu-dgpu",
        "requirement": "NVIDIA RTX 2000 Ada Laptop 8GB at 0000:01:00.0 (nvidia-open/GSP-RM/PRIME/CUDA)",
    },
    {
        "id": "storage-dual-nvme-opal2",
        "subsystem": "storage",
        "requirement": "Dual M.2 PCIe 4.0 x4 NVMe controllers (TCG Opal2 capable)",
    },
    {
        "id": "wifi6e-ax211",
        "subsystem": "wifi",
        "requirement": "Intel Wi-Fi 6E AX211 (iwlwifi + wireless netdev)",
    },
    {
        "id": "bluetooth-53",
        "subsystem": "bluetooth",
        "requirement": "Bluetooth 5.3 controller (btusb + HCI device)",
    },
    {
        "id": "tb4-usb4-sd-express",
        "subsystem": "ports",
        "requirement": "2x Thunderbolt 4 / USB4 domains + SD Express 7.0 reader (rtsx_pci_sdmmc)",
    },
    {
        "id": "audio-alc3306-hda",
        "subsystem": "audio",
        "requirement": "Realtek ALC3306 HDA codec",
    },
    {
        "id": "camera-fhd-ir-uvc",
        "subsystem": "camera",
        "requirement": "FHD + IR UVC video capture nodes (uvcvideo)",
    },
    {
        "id": "power-s0ix-thinkpad-ec",
        "subsystem": "power",
        "requirement": "94Wh battery, S0ix (s2idle) default sleep, thinkpad_acpi EC driver",
    },
    {
        "id": "display-wqxga-2560x1600-hidpi",
        "subsystem": "display",
        "requirement": "16in eDP WQXGA 2560x1600 165Hz HiDPI mode and Wayland scale recommendation",
    },
)

GATE_IDS: tuple[str, ...] = tuple(g["id"] for g in GATES)
GATE_ID_SET: frozenset[str] = frozenset(GATE_IDS)

VALID_VERDICTS: frozenset[str] = frozenset({"pass", "fail", "incomplete"})
VALID_STATUS_RE = re.compile(r"^(pass|fail|skipped:[a-z0-9][a-z0-9._-]*)$")


def _is_forbidden_secret_path(path_str: str) -> bool:
    normalized = path_str.replace("\\", "/").lower()
    for token in FORBIDDEN_SECRET_SUBSTRINGS:
        if token in normalized:
            return True
    for suffix in FORBIDDEN_SECRET_SUFFIXES:
        if normalized.endswith(suffix):
            return True
    return False


def validate_safe_output_path(path_str: str) -> pathlib.Path:
    """Validate an output file path against symlinks and secret-like locations."""
    if not path_str or "\x00" in path_str:
        raise ValueError("output path must be non-empty and contain no NUL bytes")
    if _is_forbidden_secret_path(path_str):
        raise ValueError(f"refusing forbidden secret-like output path: {path_str}")
    raw = pathlib.Path(path_str)
    if raw.is_symlink():
        raise ValueError(f"refusing symlink output path: {path_str}")
    parent = raw.parent
    if parent.exists() and parent.is_symlink():
        raise ValueError(f"refusing symlink parent directory: {parent}")
    resolved_parent = os.path.realpath(str(parent))
    resolved = pathlib.Path(resolved_parent) / raw.name
    if _is_forbidden_secret_path(str(resolved)):
        raise ValueError(f"refusing resolved secret-like output path: {resolved}")
    return resolved


def validate_safe_read_path(path_str: str) -> pathlib.Path:
    """Validate an input file path against symlinks and secret-like locations."""
    if not path_str or "\x00" in path_str:
        raise ValueError("input path must be non-empty and contain no NUL bytes")
    if _is_forbidden_secret_path(path_str):
        raise ValueError(f"refusing forbidden secret-like input path: {path_str}")
    raw = pathlib.Path(path_str)
    if raw.is_symlink():
        raise ValueError(f"refusing symlink input path: {path_str}")
    resolved = pathlib.Path(os.path.realpath(str(raw)))
    if _is_forbidden_secret_path(str(resolved)):
        raise ValueError(f"refusing resolved secret-like input path: {resolved}")
    return resolved


def validate_safe_root_dir(path_str: str, label: str) -> pathlib.Path:
    """Validate a sysfs/procfs root directory (must be a real directory, not a secret path)."""
    if not path_str or "\x00" in path_str:
        raise ValueError(f"{label} path must be non-empty and contain no NUL bytes")
    if _is_forbidden_secret_path(path_str):
        raise ValueError(f"refusing forbidden secret-like {label} path: {path_str}")
    raw = pathlib.Path(path_str)
    if raw.is_symlink():
        raise ValueError(f"refusing symlink {label} root: {path_str}")
    resolved = pathlib.Path(os.path.realpath(str(raw)))
    if _is_forbidden_secret_path(str(resolved)):
        raise ValueError(f"refusing resolved secret-like {label} root: {resolved}")
    return resolved


def _read_text(path: pathlib.Path) -> str | None:
    try:
        if path.is_file() or (path.exists() and not path.is_dir()):
            return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    return None


def _driver_name(dev_path: pathlib.Path) -> str | None:
    drv = dev_path / "driver"
    try:
        if drv.is_symlink():
            return os.path.basename(os.readlink(drv))
        if drv.is_dir():
            return _read_text(drv / "name")
    except OSError:
        return None
    return None


def _safe_listdir(path: pathlib.Path) -> list[pathlib.Path]:
    try:
        return sorted(path.iterdir(), key=lambda p: p.name)
    except OSError:
        return []


def compute_hidpi_recommendation(
    width: int = 2560,
    height: int = 1600,
    diagonal_in: float = EXPECTED_DISPLAY_DIAGONAL_IN,
) -> dict[str, Any]:
    """Compute PPI and Wayland/DRM scale recommendation for a panel geometry."""
    if width <= 0 or height <= 0 or diagonal_in <= 0.0:
        raise ValueError("width, height, and diagonal_in must all be positive")
    diag_px = math.hypot(width, height)
    ppi = diag_px / diagonal_in
    ideal_scale = ppi / 96.0
    # Nearest common Wayland fractional scale step (0.25 increments) in [1.0, 3.0].
    fractional_scale = max(1.0, min(3.0, round(ideal_scale * 4.0) / 4.0))
    # Conservative integer scale for XWayland/legacy apps that avoid blur.
    integer_scale = max(1, min(3, round(ideal_scale)))
    # Prefer 1.5x or 1.75x when ideal is between 1.4 and 2.1 for WQXGA 16" sharpness.
    recommended_wayland_scale = 2.0 if ppi >= 180.0 and abs(ideal_scale - 2.0) <= 0.15 else fractional_scale
    return {
        "width": width,
        "height": height,
        "diagonal_in": round(diagonal_in, 2),
        "ppi": round(ppi, 1),
        "ideal_scale_96dpi": round(ideal_scale, 2),
        "recommended_wayland_scale": recommended_wayland_scale,
        "recommended_integer_scale": integer_scale,
        "logical_resolution_recommended": f"{round(width / recommended_wayland_scale)}x{round(height / recommended_wayland_scale)}",
        "logical_resolution_integer": f"{width // integer_scale}x{height // integer_scale}",
    }


def _compute_accounting(results: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"pass": 0, "fail": 0, "skipped": 0}
    seen_ids: set[str] = set()
    invalid_rows = 0
    duplicate_ids = 0
    for row in results:
        if not isinstance(row, dict):
            invalid_rows += 1
            continue
        gid = row.get("id")
        st = row.get("status", "")
        if not isinstance(gid, str) or gid not in GATE_ID_SET:
            invalid_rows += 1
            continue
        if gid in seen_ids:
            duplicate_ids += 1
            continue
        seen_ids.add(gid)
        if st == "pass":
            counts["pass"] += 1
        elif st == "fail":
            counts["fail"] += 1
        elif isinstance(st, str) and VALID_STATUS_RE.match(st) and st.startswith("skipped:"):
            counts["skipped"] += 1
        else:
            invalid_rows += 1
    total = len(GATES)
    ok = (
        invalid_rows == 0
        and duplicate_ids == 0
        and len(results) == total
        and seen_ids == GATE_ID_SET
        and sum(counts.values()) == total
    )
    if counts["fail"] > 0:
        verdict = "fail"
    elif not ok or counts["skipped"] > 0:
        verdict = "incomplete"
    else:
        verdict = "pass"
    return {
        "summary": counts,
        "accounting_ok": ok,
        "overall": {
            "verdict": verdict,
            "total": total,
        },
    }


def _base_payload(mode: str, scope: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "profile": PROFILE,
        "sku": SKU,
        "arch": ARCH,
        "mode": mode,
        "scope": scope,
        "read_only": True,
        "mutated_paths": [],
        "secrets_read": False,
    }


def _probe_dmi(sys_root: pathlib.Path) -> tuple[dict[str, Any], bool]:
    # Never read product_serial, board_serial, chassis_serial, or product_uuid.
    dmi_dir = sys_root / "class" / "dmi" / "id"
    vendor = _read_text(dmi_dir / "sys_vendor")
    product_name = _read_text(dmi_dir / "product_name")
    product_version = _read_text(dmi_dir / "product_version")
    bios_version = _read_text(dmi_dir / "bios_version")
    bios_date = _read_text(dmi_dir / "bios_date")
    observed = {
        "sys_vendor": vendor or "unknown",
        "product_name": product_name or "unknown",
        "product_version": product_version or "unknown",
        "bios_version": bios_version or "unknown",
        "bios_date": bios_date or "unknown",
    }
    if vendor is None and product_name is None and product_version is None:
        return (
            {
                "id": "dmi-thinkpad-p16-gen2",
                "status": "skipped:dmi-unreadable",
                "detail": "DMI sysfs entries unavailable",
                "observed": observed,
            },
            False,
        )
    vendor_ok = (vendor or "").upper() == EXPECTED_VENDOR
    combined = f"{product_name or ''} {product_version or ''}"
    product_ok = all(tok.lower() in combined.lower() for tok in EXPECTED_PRODUCT_TOKENS)
    is_target = vendor_ok and product_ok
    return (
        {
            "id": "dmi-thinkpad-p16-gen2",
            "status": "pass" if is_target else "skipped:hardware-mismatch",
            "detail": (
                "Matched LENOVO ThinkPad P16 Gen 2 (21FA)"
                if is_target
                else f"Host DMI does not match {EXPECTED_VENDOR} {SKU}"
            ),
            "observed": observed,
        },
        is_target,
    )


def _probe_cpu(sys_root: pathlib.Path, proc_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    cpuinfo = _read_text(proc_root / "cpuinfo")
    if cpuinfo is None:
        return {
            "id": "cpu-i7-13700hx-topology",
            "status": "skipped:proc-cpuinfo-unreadable",
            "detail": "/proc/cpuinfo unavailable",
            "observed": {},
        }
    model_names = re.findall(r"^model name\s*:\s*(.+)$", cpuinfo, flags=re.MULTILINE)
    flags_matches = re.findall(r"^flags\s*:\s*(.+)$", cpuinfo, flags=re.MULTILINE)
    model = model_names[0].strip() if model_names else "unknown"
    logical_cpus = len(re.findall(r"^processor\s*:\s*\d+", cpuinfo, flags=re.MULTILINE))
    flags = set(flags_matches[0].split()) if flags_matches else set()
    pstate_status = _read_text(sys_root / "devices" / "system" / "cpu" / "intel_pstate" / "status")
    has_hwp = "hwp" in flags
    has_hfi = "hfi" in flags or (sys_root / "kernel" / "debug" / "x86" / "intel_hfi").exists()
    cpu_dir = sys_root / "devices" / "system" / "cpu" / "cpu0"
    has_acpi_cpc = (cpu_dir / "acpi_cppc").exists()
    observed = {
        "model": model,
        "logical_cpus": logical_cpus,
        "intel_pstate_status": pstate_status or "unknown",
        "has_hwp_flag": has_hwp,
        "has_hfi": has_hfi,
        "has_acpi_cpc": has_acpi_cpc,
    }
    if EXPECTED_CPU_TOKEN not in model:
        return {
            "id": "cpu-i7-13700hx-topology",
            "status": "skipped:hardware-mismatch" if not is_target else "fail",
            "detail": f"Expected {EXPECTED_CPU_TOKEN} CPU, observed {model}",
            "observed": observed,
        }
    if logical_cpus != EXPECTED_LOGICAL_CPUS:
        return {
            "id": "cpu-i7-13700hx-topology",
            "status": "fail",
            "detail": f"Expected {EXPECTED_LOGICAL_CPUS} logical threads (8P+8E), observed {logical_cpus}",
            "observed": observed,
        }
    if pstate_status != "active" or not has_hwp:
        return {
            "id": "cpu-i7-13700hx-topology",
            "status": "fail",
            "detail": "i7-13700HX requires intel_pstate=active and HWP flag for hybrid scheduling",
            "observed": observed,
        }
    return {
        "id": "cpu-i7-13700hx-topology",
        "status": "pass",
        "detail": (
            "i7-13700HX 24T active HWP verified"
            + (" (ACPI _CPC + HFI present)" if (has_acpi_cpc and has_hfi) else " (ITMT/HFI telemetry partial)")
        ),
        "observed": observed,
    }


def _probe_memory(proc_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    meminfo = _read_text(proc_root / "meminfo")
    if meminfo is None:
        return {
            "id": "memory-ddr5-5600",
            "status": "skipped:proc-meminfo-unreadable",
            "detail": "/proc/meminfo unavailable",
            "observed": {},
        }
    m = re.search(r"^MemTotal:\s+(\d+)\s+kB$", meminfo, flags=re.MULTILINE)
    if not m:
        return {
            "id": "memory-ddr5-5600",
            "status": "skipped:memtotal-unparsed",
            "detail": "Could not parse MemTotal from /proc/meminfo",
            "observed": {},
        }
    total_kib = int(m.group(1))
    total_gib = round(total_kib / (1024 * 1024), 2)
    observed = {
        "mem_total_kib": total_kib,
        "mem_total_gib": total_gib,
        "dimm_speed_verified": False,
        "note": "DDR5-5600 speed and 4-slot population require root dmidecode -t 17 (not run read-only).",
    }
    if not is_target:
        return {
            "id": "memory-ddr5-5600",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({total_gib} GiB detected); DDR5-5600 slot check skipped",
            "observed": observed,
        }
    if total_kib >= EXPECTED_MIN_MEM_KIB:
        return {
            "id": "memory-ddr5-5600",
            "status": "skipped:dimm-speed-requires-dmidecode",
            "detail": f"{total_gib} GiB present (>= 30 GiB threshold); DDR5-5600/4-slot check requires dmidecode -t 17",
            "observed": observed,
        }
    return {
        "id": "memory-ddr5-5600",
        "status": "fail",
        "detail": f"Installed RAM {total_gib} GiB is below 32GB P16 Gen 2 baseline",
        "observed": observed,
    }


def _probe_pci_gpu(
    sys_root: pathlib.Path,
    gate_id: str,
    slot: str,
    expected_vendor: str,
    allowed_drivers: tuple[str, ...],
    label: str,
    is_target: bool,
) -> dict[str, Any]:
    dev_path = sys_root / "bus" / "pci" / "devices" / slot
    if not dev_path.exists():
        return {
            "id": gate_id,
            "status": "skipped:hardware-mismatch" if not is_target else "fail",
            "detail": f"{label} PCI slot {slot} absent",
            "observed": {"pci_slot": slot, "present": False},
        }
    vendor = (_read_text(dev_path / "vendor") or "").lower()
    device = (_read_text(dev_path / "device") or "").lower()
    pci_class = (_read_text(dev_path / "class") or "").lower()
    driver = _driver_name(dev_path) or "unbound"
    runtime_status = _read_text(dev_path / "power" / "runtime_status") or "unknown"
    power_control = _read_text(dev_path / "power" / "control") or "unknown"
    drm_nodes = sorted(p.name for p in _safe_listdir(dev_path / "drm"))
    observed: dict[str, Any] = {
        "pci_slot": slot,
        "vendor": vendor,
        "device": device,
        "class": pci_class,
        "driver": driver,
        "runtime_status": runtime_status,
        "power_control": power_control,
        "drm_nodes": drm_nodes,
    }
    if vendor != expected_vendor or not pci_class.startswith("0x03"):
        return {
            "id": gate_id,
            "status": "skipped:hardware-mismatch" if not is_target else "fail",
            "detail": f"Slot {slot} does not match {label} (vendor={vendor}, class={pci_class})",
            "observed": observed,
        }
    if driver not in allowed_drivers:
        return {
            "id": gate_id,
            "status": "fail" if is_target else "skipped:hardware-mismatch",
            "detail": f"{label} driver is {driver}, expected one of {', '.join(allowed_drivers)}",
            "observed": observed,
        }
    if gate_id == "gpu-nvidia-rtx2000-ada-dgpu":
        gsp_params = _read_text(sys_root / "module" / "nvidia" / "parameters" / "NVreg_EnableGpuFirmware")
        observed["gsp_firmware_param"] = gsp_params or "unknown"
        observed["cuda_cli_present"] = shutil.which("nvidia-smi") is not None
        if not is_target:
            return {
                "id": gate_id,
                "status": "skipped:hardware-mismatch",
                "detail": f"NVIDIA GPU present at {slot} on non-P16 host (device={device})",
                "observed": observed,
            }
        return {
            "id": gate_id,
            "status": "pass",
            "detail": f"{label} bound to {driver} with DRM nodes {', '.join(drm_nodes) or 'none'}",
            "observed": observed,
        }
    if not drm_nodes:
        return {
            "id": gate_id,
            "status": "fail",
            "detail": f"{label} bound to {driver} but exposes no DRM nodes",
            "observed": observed,
        }
    return {
        "id": gate_id,
        "status": "pass" if is_target else "skipped:hardware-mismatch",
        "detail": f"{label} bound to {driver} ({', '.join(drm_nodes)})",
        "observed": observed,
    }


def _probe_storage(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    nvme_dir = sys_root / "class" / "nvme"
    controllers: list[dict[str, Any]] = []
    for entry in _safe_listdir(nvme_dir):
        dev = entry / "device"
        model = _read_text(entry / "model") or "unknown"
        speed = _read_text(dev / "current_link_speed") or "unknown"
        width = _read_text(dev / "current_link_width") or "unknown"
        controllers.append(
            {
                "name": entry.name,
                "model": model,
                "pcie_link_speed": speed,
                "pcie_link_width": width,
            }
        )
    observed = {
        "nvme_count": len(controllers),
        "controllers": controllers,
        "opal2_verified": False,
        "opal2_note": "TCG Opal2 status requires read-only sedutil-cli/nvme-cli probe.",
    }
    if not is_target:
        return {
            "id": "storage-dual-nvme-opal2",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(controllers)} NVMe controller(s) observed)",
            "observed": observed,
        }
    if not controllers:
        return {
            "id": "storage-dual-nvme-opal2",
            "status": "fail",
            "detail": "No NVMe controllers detected under /sys/class/nvme",
            "observed": observed,
        }
    if len(controllers) < EXPECTED_NVME_COUNT:
        return {
            "id": "storage-dual-nvme-opal2",
            "status": "skipped:single-nvme-populated",
            "detail": f"Only {len(controllers)}/{EXPECTED_NVME_COUNT} M.2 NVMe slot(s) populated",
            "observed": observed,
        }
    gen4_x4_ok = all("16.0 GT/s" in c["pcie_link_speed"] and c["pcie_link_width"] == "4" for c in controllers)
    if not gen4_x4_ok:
        return {
            "id": "storage-dual-nvme-opal2",
            "status": "skipped:pcie-link-speed-unconfirmed",
            "detail": f"{len(controllers)} NVMe controllers present; PCIe 4.0 x4 link rate not confirmed on all slots",
            "observed": observed,
        }
    return {
        "id": "storage-dual-nvme-opal2",
        "status": "skipped:opal2-requires-live-probe",
        "detail": f"{len(controllers)} NVMe PCIe 4.0 x4 controllers verified; Opal2 check requires sedutil-cli",
        "observed": observed,
    }


def _probe_wifi(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for entry in _safe_listdir(sys_root / "class" / "net"):
        if not (entry / "wireless").exists():
            continue
        dev = entry / "device"
        drv = _driver_name(dev) or "unknown"
        vendor = (_read_text(dev / "vendor") or "").lower()
        device = (_read_text(dev / "device") or "").lower()
        matches.append({"iface": entry.name, "driver": drv, "vendor": vendor, "device": device})
    observed = {"wireless_ifaces": matches}
    if not is_target:
        return {
            "id": "wifi6e-ax211",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(matches)} wireless interface(s) observed)",
            "observed": observed,
        }
    iwl = [m for m in matches if m["driver"] == "iwlwifi" and m["vendor"] == "0x8086"]
    if iwl:
        return {
            "id": "wifi6e-ax211",
            "status": "pass",
            "detail": f"Intel Wi-Fi 6E interface {iwl[0]['iface']} bound to iwlwifi",
            "observed": observed,
        }
    return {
        "id": "wifi6e-ax211",
        "status": "fail",
        "detail": "Expected Intel AX211 wireless interface bound to iwlwifi",
        "observed": observed,
    }


def _probe_bluetooth(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    hci_devs = [p.name for p in _safe_listdir(sys_root / "class" / "bluetooth") if p.name.startswith("hci")]
    btusb_bound = (sys_root / "module" / "btusb").exists() or (sys_root / "bus" / "usb" / "drivers" / "btusb").exists()
    observed = {"hci_devices": hci_devs, "btusb_present": btusb_bound}
    if not is_target:
        return {
            "id": "bluetooth-53",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(hci_devs)} HCI device(s) observed)",
            "observed": observed,
        }
    if hci_devs and btusb_bound:
        return {
            "id": "bluetooth-53",
            "status": "pass",
            "detail": f"Bluetooth controller(s) {', '.join(hci_devs)} active with btusb",
            "observed": observed,
        }
    return {
        "id": "bluetooth-53",
        "status": "fail",
        "detail": "Missing Bluetooth HCI device or btusb driver binding",
        "observed": observed,
    }


def _probe_tb4_sd(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    tb_domains = [p.name for p in _safe_listdir(sys_root / "bus" / "thunderbolt" / "devices") if p.name.startswith("domain")]
    sd_driver_present = (
        (sys_root / "bus" / "pci" / "drivers" / "rtsx_pci").exists()
        or (sys_root / "module" / "rtsx_pci_sdmmc").exists()
    )
    observed = {
        "thunderbolt_domains": tb_domains,
        "thunderbolt_domain_count": len(tb_domains),
        "rtsx_sd_express_driver": sd_driver_present,
    }
    if not is_target:
        return {
            "id": "tb4-usb4-sd-express",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(tb_domains)} TB4 domain(s), rtsx={sd_driver_present})",
            "observed": observed,
        }
    if len(tb_domains) >= EXPECTED_TB4_DOMAINS and sd_driver_present:
        return {
            "id": "tb4-usb4-sd-express",
            "status": "pass",
            "detail": f"{len(tb_domains)} Thunderbolt 4/USB4 domains + rtsx_pci_sdmmc present",
            "observed": observed,
        }
    return {
        "id": "tb4-usb4-sd-express",
        "status": "fail",
        "detail": f"Expected >= {EXPECTED_TB4_DOMAINS} TB4 domains and rtsx_pci_sdmmc (got {len(tb_domains)}, rtsx={sd_driver_present})",
        "observed": observed,
    }


def _probe_audio(sys_root: pathlib.Path, proc_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    codecs: list[str] = []
    sound_asound = proc_root / "asound"
    for card_dir in _safe_listdir(sound_asound):
        if not card_dir.name.startswith("card") or not card_dir.is_dir():
            continue
        for item in _safe_listdir(card_dir):
            if item.name.startswith("codec#"):
                text = _read_text(item) or ""
                m = re.search(r"^Codec:\s*(.+)$", text, flags=re.MULTILINE)
                if m:
                    codecs.append(m.group(1).strip())
    has_alc3306 = any("alc3306" in c.lower() for c in codecs)
    hda_cards = [p.name for p in _safe_listdir(sys_root / "class" / "sound") if p.name.startswith("card")]
    observed = {"hda_cards": hda_cards, "codecs": codecs}
    if not is_target:
        return {
            "id": "audio-alc3306-hda",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(codecs)} HDA codec(s) read)",
            "observed": observed,
        }
    if has_alc3306:
        return {
            "id": "audio-alc3306-hda",
            "status": "pass",
            "detail": "Realtek ALC3306 HDA codec detected",
            "observed": observed,
        }
    if not codecs:
        return {
            "id": "audio-alc3306-hda",
            "status": "skipped:asound-codec-unreadable",
            "detail": "No /proc/asound codec descriptors readable",
            "observed": observed,
        }
    return {
        "id": "audio-alc3306-hda",
        "status": "fail",
        "detail": f"Expected Realtek ALC3306 HDA codec, observed {', '.join(codecs)}",
        "observed": observed,
    }


def _probe_camera(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    uvc_nodes: list[dict[str, str]] = []
    for node in _safe_listdir(sys_root / "class" / "video4linux"):
        if not node.name.startswith("video"):
            continue
        name = _read_text(node / "name") or "unknown"
        drv = _driver_name(node / "device") or "unknown"
        if drv == "uvcvideo":
            uvc_nodes.append({"node": node.name, "name": name, "driver": drv})
    observed = {"uvc_nodes": uvc_nodes, "uvc_count": len(uvc_nodes)}
    if not is_target:
        return {
            "id": "camera-fhd-ir-uvc",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(uvc_nodes)} uvcvideo node(s) observed)",
            "observed": observed,
        }
    if len(uvc_nodes) >= 2:
        return {
            "id": "camera-fhd-ir-uvc",
            "status": "pass",
            "detail": f"{len(uvc_nodes)} uvcvideo capture nodes present (FHD + IR class)",
            "observed": observed,
        }
    return {
        "id": "camera-fhd-ir-uvc",
        "status": "fail",
        "detail": f"Expected >= 2 uvcvideo nodes for FHD + IR camera, observed {len(uvc_nodes)}",
        "observed": observed,
    }


def _probe_power(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    bats: list[dict[str, Any]] = []
    for entry in _safe_listdir(sys_root / "class" / "power_supply"):
        if not entry.name.startswith("BAT"):
            continue
        energy_raw = _read_text(entry / "energy_full_design")
        energy_uwh = int(energy_raw) if energy_raw and energy_raw.isdigit() else None
        bats.append({"name": entry.name, "energy_full_design_uwh": energy_uwh})
    mem_sleep = _read_text(sys_root / "power" / "mem_sleep") or ""
    s0ix_default = "[s2idle]" in mem_sleep
    thinkpad_ec = (
        (sys_root / "bus" / "platform" / "drivers" / "thinkpad_acpi").exists()
        or (sys_root / "devices" / "platform" / "thinkpad_acpi").exists()
    )
    observed = {
        "batteries": bats,
        "mem_sleep": mem_sleep or "unknown",
        "s0ix_default": s0ix_default,
        "thinkpad_acpi_present": thinkpad_ec,
    }
    if not is_target:
        return {
            "id": "power-s0ix-thinkpad-ec",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host (batteries={len(bats)}, s2idle={s0ix_default}, thinkpad_acpi={thinkpad_ec})",
            "observed": observed,
        }
    bat_ok = any((b["energy_full_design_uwh"] or 0) >= EXPECTED_MIN_BATTERY_UWH for b in bats)
    if bat_ok and s0ix_default and thinkpad_ec:
        return {
            "id": "power-s0ix-thinkpad-ec",
            "status": "pass",
            "detail": "94Wh-class battery, S0ix [s2idle] default, and thinkpad_acpi verified",
            "observed": observed,
        }
    return {
        "id": "power-s0ix-thinkpad-ec",
        "status": "fail",
        "detail": f"Power check failed (bat_ok={bat_ok}, s0ix_default={s0ix_default}, thinkpad_acpi={thinkpad_ec})",
        "observed": observed,
    }


def _probe_display(sys_root: pathlib.Path, is_target: bool) -> dict[str, Any]:
    edp_modes: dict[str, list[str]] = {}
    for conn in _safe_listdir(sys_root / "class" / "drm"):
        if "-eDP-" not in conn.name:
            continue
        modes_text = _read_text(conn / "modes") or ""
        modes = [line.strip() for line in modes_text.splitlines() if line.strip()]
        edp_modes[conn.name] = modes
    hidpi = compute_hidpi_recommendation(2560, 1600, EXPECTED_DISPLAY_DIAGONAL_IN)
    has_wqxga = any(EXPECTED_DISPLAY_MODE in modes for modes in edp_modes.values())
    observed = {
        "edp_connectors": edp_modes,
        "hidpi_recommendation": hidpi,
        "refresh_rate_note": "165Hz refresh verification requires DRM/Wayland mode query (e.g. wlr-randr/drm_info).",
    }
    if not is_target:
        return {
            "id": "display-wqxga-2560x1600-hidpi",
            "status": "skipped:hardware-mismatch",
            "detail": f"Non-P16 host ({len(edp_modes)} eDP connector(s) observed)",
            "observed": observed,
        }
    if not edp_modes:
        return {
            "id": "display-wqxga-2560x1600-hidpi",
            "status": "skipped:no-edp-connector",
            "detail": "No internal eDP connector visible in /sys/class/drm",
            "observed": observed,
        }
    if has_wqxga:
        return {
            "id": "display-wqxga-2560x1600-hidpi",
            "status": "pass",
            "detail": (
                f"WQXGA {EXPECTED_DISPLAY_MODE} present; recommended Wayland scale "
                f"{hidpi['recommended_wayland_scale']}x (integer {hidpi['recommended_integer_scale']}x)"
            ),
            "observed": observed,
        }
    return {
        "id": "display-wqxga-2560x1600-hidpi",
        "status": "fail",
        "detail": f"Internal eDP connector missing expected {EXPECTED_DISPLAY_MODE} mode",
        "observed": observed,
    }


def probe_roots(
    sys_root: pathlib.Path,
    proc_root: pathlib.Path,
    *,
    mode: str = "probe-host",
    scope: str = "host-readonly",
    strict_target: bool = False,
) -> dict[str, Any]:
    """Run all 13 read-only ThinkPad P16 Gen 2 checks against sys_root and proc_root."""
    dmi_row, is_target = _probe_dmi(sys_root)
    if strict_target and not is_target and dmi_row["status"] == "skipped:hardware-mismatch":
        dmi_row["status"] = "fail"
        dmi_row["detail"] += " (strict-target enabled)"
    results = [
        dmi_row,
        _probe_cpu(sys_root, proc_root, is_target),
        _probe_memory(proc_root, is_target),
        _probe_pci_gpu(
            sys_root,
            "gpu-intel-uhd-igpu",
            EXPECTED_INTEL_PCI_SLOT,
            "0x8086",
            ("i915", "xe"),
            "Intel UHD iGPU",
            is_target,
        ),
        _probe_pci_gpu(
            sys_root,
            "gpu-nvidia-rtx2000-ada-dgpu",
            EXPECTED_NVIDIA_PCI_SLOT,
            "0x10de",
            ("nvidia",),
            "NVIDIA RTX 2000 Ada Laptop dGPU",
            is_target,
        ),
        _probe_storage(sys_root, is_target),
        _probe_wifi(sys_root, is_target),
        _probe_bluetooth(sys_root, is_target),
        _probe_tb4_sd(sys_root, is_target),
        _probe_audio(sys_root, proc_root, is_target),
        _probe_camera(sys_root, is_target),
        _probe_power(sys_root, is_target),
        _probe_display(sys_root, is_target),
    ]
    gaps: list[str] = []
    if not is_target:
        gaps.append("Host DMI does not match physical ThinkPad P16 Gen 2 (21FA002TUS)")
    for row in results:
        if row["status"].startswith("skipped:"):
            gaps.append(f"{row['id']}: {row['status']}")
    payload = _base_payload(mode, scope)
    payload.update(
        {
            "host_arch": platform.machine(),
            "target_matched": is_target,
            "results": results,
            "gaps": gaps,
        }
    )
    payload.update(_compute_accounting(results))
    return payload


def cmd_inventory() -> dict[str, Any]:
    return {
        **_base_payload("inventory", "reference-metadata"),
        "gate_count": len(GATES),
        "gates": list(GATES),
        "hardware_manifest": HARDWARE_MANIFEST,
        "hidpi_default": compute_hidpi_recommendation(),
    }


def cmd_plan() -> dict[str, Any]:
    results = [
        {"id": g["id"], "status": "skipped:hardware-absent", "detail": g["requirement"]}
        for g in GATES
    ]
    payload = _base_payload("plan", "plan-only")
    payload.update(
        {
            "target_matched": False,
            "results": results,
            "gaps": ["Requires physical ThinkPad P16 Gen 2 (21FA002TUS) bare-metal verification"],
        }
    )
    payload.update(_compute_accounting(results))
    return payload


def _write_file(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _link_dir(link_path: pathlib.Path, target_dir: pathlib.Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(str(target_dir), str(link_path))


def populate_synthetic_p16_fixture(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """Populate a synthetic ThinkPad P16 Gen 2 sysfs/procfs tree inside root."""
    sys_root = root / "sys"
    proc_root = root / "proc"

    # DMI (strictly non-secret identity fields only)
    dmi = sys_root / "class" / "dmi" / "id"
    _write_file(dmi / "sys_vendor", "LENOVO\n")
    _write_file(dmi / "product_name", "21FA002TUS\n")
    _write_file(dmi / "product_version", "ThinkPad P16 Gen 2\n")
    _write_file(dmi / "bios_version", "N3TET99W (1.99 )\n")
    _write_file(dmi / "bios_date", "01/15/2026\n")

    # CPU: 24 logical threads i7-13700HX + intel_pstate=active + HWP/HFI + ACPI _CPC
    cpu_blocks = []
    for i in range(EXPECTED_LOGICAL_CPUS):
        cpu_blocks.append(
            f"processor\t: {i}\n"
            "vendor_id\t: GenuineIntel\n"
            "model name\t: 13th Gen Intel(R) Core(TM) i7-13700HX\n"
            "flags\t\t: fpu vme de pse hwp hwp_notify hwp_epp hfi\n"
        )
    _write_file(proc_root / "cpuinfo", "\n".join(cpu_blocks))
    _write_file(sys_root / "devices" / "system" / "cpu" / "intel_pstate" / "status", "active\n")
    (sys_root / "devices" / "system" / "cpu" / "cpu0" / "acpi_cppc").mkdir(parents=True, exist_ok=True)

    # Memory: 32 GiB
    _write_file(proc_root / "meminfo", "MemTotal:       32600000 kB\nMemFree:        24000000 kB\n")

    # GPUs
    drivers = sys_root / "bus" / "pci" / "drivers"
    igpu = sys_root / "bus" / "pci" / "devices" / EXPECTED_INTEL_PCI_SLOT
    _write_file(igpu / "vendor", "0x8086\n")
    _write_file(igpu / "device", "0xa788\n")
    _write_file(igpu / "class", "0x030000\n")
    _write_file(igpu / "power" / "runtime_status", "active\n")
    _write_file(igpu / "power" / "control", "auto\n")
    (igpu / "drm" / "card0").mkdir(parents=True, exist_ok=True)
    (igpu / "drm" / "renderD128").mkdir(parents=True, exist_ok=True)
    _link_dir(igpu / "driver", drivers / "i915")

    dgpu = sys_root / "bus" / "pci" / "devices" / EXPECTED_NVIDIA_PCI_SLOT
    _write_file(dgpu / "vendor", "0x10de\n")
    _write_file(dgpu / "device", "0x28b8\n")
    _write_file(dgpu / "class", "0x030000\n")
    _write_file(dgpu / "power" / "runtime_status", "suspended\n")
    _write_file(dgpu / "power" / "control", "auto\n")
    (dgpu / "drm" / "card1").mkdir(parents=True, exist_ok=True)
    (dgpu / "drm" / "renderD129").mkdir(parents=True, exist_ok=True)
    _link_dir(dgpu / "driver", drivers / "nvidia")
    _write_file(sys_root / "module" / "nvidia" / "parameters" / "NVreg_EnableGpuFirmware", "1\n")

    # Dual M.2 NVMe PCIe 4.0 x4
    for idx in (0, 1):
        nvme = sys_root / "class" / "nvme" / f"nvme{idx}"
        _write_file(nvme / "model", f"Synthetic NVMe Opal2 #{idx}\n")
        _write_file(nvme / "device" / "current_link_speed", "16.0 GT/s PCIe\n")
        _write_file(nvme / "device" / "current_link_width", "4\n")

    # Wi-Fi 6E AX211
    wlan = sys_root / "class" / "net" / "wlan0"
    (wlan / "wireless").mkdir(parents=True, exist_ok=True)
    _write_file(wlan / "device" / "vendor", "0x8086\n")
    _write_file(wlan / "device" / "device", "0x7a70\n")
    _link_dir(wlan / "device" / "driver", drivers / "iwlwifi")

    # Bluetooth 5.3
    (sys_root / "class" / "bluetooth" / "hci0").mkdir(parents=True, exist_ok=True)
    (sys_root / "module" / "btusb").mkdir(parents=True, exist_ok=True)

    # Dual Thunderbolt 4 + SD Express 7.0
    (sys_root / "bus" / "thunderbolt" / "devices" / "domain0").mkdir(parents=True, exist_ok=True)
    (sys_root / "bus" / "thunderbolt" / "devices" / "domain1").mkdir(parents=True, exist_ok=True)
    (sys_root / "bus" / "pci" / "drivers" / "rtsx_pci").mkdir(parents=True, exist_ok=True)

    # Realtek ALC3306 HDA
    (sys_root / "class" / "sound" / "card0").mkdir(parents=True, exist_ok=True)
    _write_file(proc_root / "asound" / "card0" / "codec#0", "Codec: Realtek ALC3306\nAddress: 0\n")

    # FHD + IR UVC
    usb_drv = sys_root / "bus" / "usb" / "drivers" / "uvcvideo"
    for idx, label in ((0, "Integrated Camera"), (2, "Integrated IR Camera")):
        vnode = sys_root / "class" / "video4linux" / f"video{idx}"
        _write_file(vnode / "name", f"{label}\n")
        _link_dir(vnode / "device" / "driver", usb_drv)

    # Power / S0ix / ThinkPad EC
    _write_file(sys_root / "class" / "power_supply" / "BAT0" / "energy_full_design", "94000000\n")
    _write_file(sys_root / "power" / "mem_sleep", "[s2idle] deep\n")
    (sys_root / "bus" / "platform" / "drivers" / "thinkpad_acpi").mkdir(parents=True, exist_ok=True)

    # Display 2560x1600 eDP
    _write_file(sys_root / "class" / "drm" / "card0-eDP-1" / "modes", "2560x1600\n1920x1200\n")

    return sys_root, proc_root


def cmd_self_test() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="elysian-p16-selftest-") as td:
        root = pathlib.Path(td)
        sys_root, proc_root = populate_synthetic_p16_fixture(root)
        report = probe_roots(
            sys_root,
            proc_root,
            mode="self-test",
            scope="synthetic-fixture-only",
        )
        # In the synthetic fixture, memory and storage honestly skip privileged probes.
        by_id = {r["id"]: r["status"] for r in report["results"]}
        expected_pass = {
            "dmi-thinkpad-p16-gen2",
            "cpu-i7-13700hx-topology",
            "gpu-intel-uhd-igpu",
            "gpu-nvidia-rtx2000-ada-dgpu",
            "wifi6e-ax211",
            "bluetooth-53",
            "tb4-usb4-sd-express",
            "audio-alc3306-hda",
            "camera-fhd-ir-uvc",
            "power-s0ix-thinkpad-ec",
            "display-wqxga-2560x1600-hidpi",
        }
        expected_skips = {
            "memory-ddr5-5600": "skipped:dimm-speed-requires-dmidecode",
            "storage-dual-nvme-opal2": "skipped:opal2-requires-live-probe",
        }
        fixture_ok = (
            report["accounting_ok"]
            and all(by_id.get(gid) == "pass" for gid in expected_pass)
            and all(by_id.get(gid) == st for gid, st in expected_skips.items())
        )
        # Negative test: empty sys/proc roots must never yield a pass verdict.
        empty_sys = root / "empty-sys"
        empty_proc = root / "empty-proc"
        empty_sys.mkdir()
        empty_proc.mkdir()
        neg = probe_roots(empty_sys, empty_proc, mode="self-test-negative", scope="synthetic-fixture-only")
        negative_ok = neg["accounting_ok"] and neg["summary"]["pass"] == 0 and neg["overall"]["verdict"] == "incomplete"

        report["self_test_checks"] = {
            "synthetic_p16_fixture_ok": fixture_ok,
            "negative_empty_root_zero_false_pass": negative_ok,
        }
        report["self_test_ok"] = fixture_ok and negative_ok
        if not report["self_test_ok"]:
            report["overall"]["verdict"] = "fail"
        return report


def validate_report(payload: Any) -> list[str]:
    """Validate a saved report JSON object fail-closed; returns list of error strings."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["report root must be a JSON object"]
    if payload.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {payload.get('schema')!r}")
    if payload.get("sku") != SKU:
        errors.append(f"unexpected sku: {payload.get('sku')!r}")
    if payload.get("read_only") is not True:
        errors.append("read_only must be true")
    if payload.get("secrets_read") is not False:
        errors.append("secrets_read must be false")
    if payload.get("mutated_paths") != []:
        errors.append("mutated_paths must be empty list []")

    overall = payload.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be a dict")
        overall_verdict = None
        overall_total = None
    else:
        overall_verdict = overall.get("verdict")
        overall_total = overall.get("total")
        if overall_verdict not in VALID_VERDICTS:
            errors.append(f"invalid overall.verdict: {overall_verdict!r}")
        if overall_total != len(GATES):
            errors.append(f"overall.total must be {len(GATES)}, got {overall_total!r}")

    results = payload.get("results")
    if not isinstance(results, list):
        errors.append("results must be a list")
        return errors

    recomputed = _compute_accounting(results)
    if payload.get("accounting_ok") is not True:
        errors.append("accounting_ok must be true")
    if not recomputed["accounting_ok"]:
        errors.append("results failed fail-closed accounting recomputation")
    if payload.get("summary") != recomputed["summary"]:
        errors.append(f"summary mismatch: got {payload.get('summary')!r}, expected {recomputed['summary']!r}")
    if overall_verdict is not None and overall_verdict != recomputed["overall"]["verdict"]:
        errors.append(
            f"overall.verdict mismatch: got {overall_verdict!r}, expected {recomputed['overall']['verdict']!r}"
        )
    if payload.get("scope") == "synthetic-fixture-only" and overall_verdict == "pass":
        errors.append("synthetic-fixture-only report must not claim bare-metal overall pass")
    return errors


def _emit(payload: dict[str, Any], out: str | None, quiet: bool) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out:
        target = validate_safe_output_path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    if not quiet:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Stage 4B bring-up oracle for Lenovo ThinkPad P16 Gen 2 (21FA002TUS)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("inventory", "plan", "self-test"):
        p = sub.add_parser(name)
        p.add_argument("--out", default=None)
        p.add_argument("--quiet", action="store_true")

    for name in ("probe-host", "run"):
        p = sub.add_parser(name)
        p.add_argument("--sys-root", default="/sys")
        p.add_argument("--proc-root", default="/proc")
        p.add_argument("--strict-target", action="store_true")
        p.add_argument("--out", default=None)
        p.add_argument("--quiet", action="store_true")

    p_hidpi = sub.add_parser("hidpi")
    p_hidpi.add_argument("--width", type=int, default=2560)
    p_hidpi.add_argument("--height", type=int, default=1600)
    p_hidpi.add_argument("--diagonal-in", type=float, default=EXPECTED_DISPLAY_DIAGONAL_IN)
    p_hidpi.add_argument("--out", default=None)
    p_hidpi.add_argument("--quiet", action="store_true")

    p_val = sub.add_parser("validate")
    p_val.add_argument("--report", required=True)
    p_val.add_argument("--out", default=None)
    p_val.add_argument("--quiet", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            payload = cmd_inventory()
            rc = 0
        elif args.command == "plan":
            payload = cmd_plan()
            rc = INCOMPLETE_EXIT
        elif args.command == "self-test":
            payload = cmd_self_test()
            rc = 0 if payload.get("self_test_ok") else 1
        elif args.command in ("probe-host", "run"):
            sys_root = validate_safe_root_dir(args.sys_root, "sys-root")
            proc_root = validate_safe_root_dir(args.proc_root, "proc-root")
            payload = probe_roots(
                sys_root,
                proc_root,
                mode=args.command,
                scope="host-readonly",
                strict_target=args.strict_target,
            )
            verdict = payload["overall"]["verdict"]
            rc = 0 if verdict == "pass" else (1 if verdict == "fail" else INCOMPLETE_EXIT)
        elif args.command == "hidpi":
            payload = {
                **_base_payload("hidpi", "reference-calculation"),
                "hidpi": compute_hidpi_recommendation(args.width, args.height, args.diagonal_in),
            }
            rc = 0
        else:
            report_path = validate_safe_read_path(args.report)
            data = json.loads(report_path.read_text(encoding="utf-8"))
            errors = validate_report(data)
            payload = {
                **_base_payload("validate", "report-validation"),
                "report_path": str(report_path),
                "valid": len(errors) == 0,
                "errors": errors,
            }
            rc = 0 if not errors else 1
        _emit(payload, args.out, args.quiet)
        return rc
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
