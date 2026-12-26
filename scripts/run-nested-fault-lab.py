#!/usr/bin/env python3
"""Nested L1/L2 fault-injection lab runner and fail-closed baseline validator.

Covers QMP ``blkdebug`` NVMe chaos, hard power-cut replay checks, PCIe
surprise-pull, MMIO poison, and L2-in-L1 nested campaign validation
(``DAB-1476``, ``M28.2``, ``DAB-1213``).

All VM disk paths must reside strictly under ``/agents/elysian/vms/``
(``DAB-1474``). ``shell=True`` is never used and ``/dev/*`` block devices are
never written.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
VM_DISK_PREFIX = "/agents/elysian/vms/"
VALID_STATUSES = {
    "passed_emulated_stub",
    "passed_nested_live",
    "env_blocked_qemu_missing",
    "hardware_blocked",
}
REQUIRED_SCENARIOS = (
    "nvme_blkdebug_eio_read",
    "nvme_blkdebug_eio_write",
    "nvme_blkdebug_eio_flush",
    "hard_power_cut_replay",
    "pcie_surprise_pull",
    "mmio_poison_32_64",
    "l2_nested_in_l1_isolation",
)


def validate_vm_disk_path(path: str) -> str | None:
    """Returns an error string if ``path`` escapes ``/agents/elysian/vms/``."""
    if not path.startswith(VM_DISK_PREFIX):
        return f"disk path must start with {VM_DISK_PREFIX}: {path!r}"
    rel = path[len(VM_DISK_PREFIX) :]
    if not rel or rel.endswith("/") or "\x00" in rel:
        return f"invalid disk path: {path!r}"
    for seg in rel.split("/"):
        if not seg or seg in (".", ".."):
            return f"traversal or empty segment in disk path: {path!r}"
    return None


def probe_host() -> dict[str, Any]:
    """Read-only host capability probe for nested KVM fault-lab execution."""
    nested_path = Path("/sys/module/kvm_amd/parameters/nested")
    kvm_amd_nested = False
    if nested_path.is_file():
        val = nested_path.read_text(encoding="utf-8", errors="replace").strip().lower()
        kvm_amd_nested = val in ("1", "y", "yes")
    return {
        "kvm_present": Path("/dev/kvm").exists(),
        "kvm_amd_nested": kvm_amd_nested,
        "qemu_present": shutil.which("qemu-system-x86_64") is not None,
        "vms_dir_present": Path(VM_DISK_PREFIX).is_dir(),
    }


def build_plan(disk_path: str, max_budget: int = 32) -> tuple[dict[str, Any] | None, str | None]:
    """Builds a deterministic nested fault-lab plan without executing QEMU."""
    err = validate_vm_disk_path(disk_path)
    if err is not None:
        return None, err
    if not (1 <= max_budget <= 1024):
        return None, f"max_budget must be in 1..=1024, got {max_budget}"
    plan = {
        "schema_version": SCHEMA_VERSION,
        "mode": "plan",
        "disk_path": disk_path,
        "max_budget": max_budget,
        "device_writes": "forbidden",
        "scenarios": list(REQUIRED_SCENARIOS),
        "probe": probe_host(),
    }
    return plan, None


def validate_baseline(data: dict[str, Any]) -> list[str]:
    """Fail-closed validator for ``tests/nested-fault-lab-baseline.json``."""
    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {data.get('schema_version')!r}")
    probe = data.get("host_probe")
    if not isinstance(probe, dict):
        errors.append("missing host_probe object")
    else:
        for key in ("kvm_present", "kvm_amd_nested", "qemu_present", "vms_dir_present"):
            if not isinstance(probe.get(key), bool):
                errors.append(f"host_probe.{key} must be bool")
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        errors.append("scenarios must be a non-empty list")
        return errors

    seen: set[str] = set()
    for idx, entry in enumerate(scenarios):
        if not isinstance(entry, dict):
            errors.append(f"scenarios[{idx}] must be an object")
            continue
        name = entry.get("name")
        status = entry.get("status")
        if not isinstance(name, str) or not name:
            errors.append(f"scenarios[{idx}] missing name")
            continue
        if name in seen:
            errors.append(f"duplicate scenario: {name}")
        seen.add(name)
        if status not in VALID_STATUSES:
            errors.append(f"scenario {name} invalid status: {status!r}")
            continue
        passed = entry.get("passed")
        failed = entry.get("failed")
        if type(passed) is not int or type(failed) is not int or passed < 0 or failed < 0:
            errors.append(f"scenario {name} passed/failed must be non-negative ints")
            continue
        if status in ("env_blocked_qemu_missing", "hardware_blocked") and (passed != 0 or failed != 0):
            errors.append(f"blocked scenario {name} must record passed=0 and failed=0")
        if status in ("passed_emulated_stub", "passed_nested_live") and (passed <= 0 or failed != 0):
            errors.append(f"passing scenario {name} must have passed>0 and failed=0")
    missing = set(REQUIRED_SCENARIOS) - seen
    if missing:
        errors.append(f"missing required scenarios: {sorted(missing)}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nested L1/L2 fault-injection lab runner")
    parser.add_argument("--mode", choices=("plan", "probe"), default="plan")
    parser.add_argument("--disk", default="/agents/elysian/vms/l1-fault-lab/root.qcow2")
    parser.add_argument("--max-budget", type=int, default=32)
    parser.add_argument("--check-baseline", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.check_baseline is not None:
        data = json.loads(args.check_baseline.read_text(encoding="utf-8"))
        errs = validate_baseline(data)
        if errs:
            for err in errs:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"baseline: OK ({len(data['scenarios'])} scenarios)")
        return 0

    if args.mode == "probe":
        print(json.dumps(probe_host(), indent=2))
        return 0

    plan, err = build_plan(args.disk, args.max_budget)
    if err is not None:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2
    print(json.dumps(plan, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
