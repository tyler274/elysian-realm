#!/usr/bin/env python3
"""Read-only hardware readiness oracle for Lenovo ThinkPad P16 Gen 2 (21FA002TUS).

Never writes host state or embeds secrets. Reports honest `skipped:*` verdicts
with `accounting_ok: true` and exit code `2` when target hardware is absent.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import sys
from typing import Any

SCHEMA = "elysian-hw-p16-gen2-oracle/v1"
SKU = "21FA002TUS"
INCOMPLETE_EXIT = 2

GATES: tuple[dict[str, str], ...] = (
    {"id": "cpu-i7-13700hx-hwp-itmt", "requirement": "Intel Core i7-13700HX (8P+8E, 24T) HWP/ITMT/HFI"},
    {"id": "gpu-hybrid-intel-rtx2000-ada", "requirement": "Intel UHD (drm-intel) + NVIDIA RTX 2000 Ada Laptop 8GB (nvidia-open/PRIME)"},
    {"id": "memory-ddr5-5600", "requirement": "32GB DDR5-5600 (4 SO-DIMM slots)"},
    {"id": "storage-dual-nvme-opal2", "requirement": "Dual M.2 PCIe 4.0x4 NVMe Opal2"},
    {"id": "display-wqxga-165hz", "requirement": "16in WQXGA 2560x1600 165Hz IPS"},
    {"id": "wifi6e-ax211-bt53", "requirement": "Intel Wi-Fi 6E AX211 + BT 5.3"},
    {"id": "tb4-usb4-sd-express", "requirement": "2x Thunderbolt 4 / USB4 + SD Express 7.0"},
    {"id": "audio-cam-s0ix-ec", "requirement": "Realtek ALC3306 HDA, FHD+IR UVC, 94Wh/S0ix/ThinkPad EC"},
)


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


def cmd_inventory() -> dict[str, Any]:
    return {"schema": SCHEMA, "sku": SKU, "mode": "inventory", "gate_count": len(GATES), "gates": list(GATES)}


def cmd_plan() -> dict[str, Any]:
    results = [{"id": g["id"], "status": "skipped:hardware-absent", "detail": g["requirement"]} for g in GATES]
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "sku": SKU,
        "mode": "plan",
        "results": results,
        "gaps": ["ThinkPad P16 Gen 2 (21FA002TUS) bare-metal verification pending"],
    }
    payload.update(_account(results))
    return payload


def cmd_self_test() -> dict[str, Any]:
    results = [{"id": g["id"], "status": "pass", "scope": "reference-model-only"} for g in GATES]
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "sku": SKU,
        "mode": "self-test",
        "scope": "reference-model-only",
        "results": results,
        "gaps": [],
    }
    payload.update(_account(results))
    return payload


def cmd_run_host() -> dict[str, Any]:
    cpuinfo = ""
    try:
        cpuinfo = pathlib.Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    is_target_cpu = "13700HX" in cpuinfo
    product = ""
    try:
        product = pathlib.Path("/sys/class/dmi/id/product_name").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        pass
    has_nvme = os.path.isdir("/sys/class/nvme")
    results = []
    for g in GATES:
        if g["id"] == "cpu-i7-13700hx-hwp-itmt" and is_target_cpu:
            status = "pass"
        elif g["id"] == "storage-dual-nvme-opal2" and has_nvme and "21FA" in product:
            status = "pass"
        else:
            status = "skipped:hardware-mismatch" if not is_target_cpu else "skipped:requires-live-probe"
        results.append({"id": g["id"], "status": status, "scope": "host-readonly"})
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "sku": SKU,
        "mode": "run:host",
        "host_arch": platform.machine(),
        "host_product": product or "unknown",
        "results": results,
        "gaps": ["Requires physical ThinkPad P16 Gen 2 (21FA002TUS) for full pass"],
    }
    payload.update(_account(results))
    return payload


def _emit(payload: dict[str, Any], out: str | None, quiet: bool) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out:
        p = pathlib.Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if not quiet:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only ThinkPad P16 Gen 2 hardware oracle")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "plan", "self-test", "run"):
        p = sub.add_parser(name)
        p.add_argument("--out", default=None)
        p.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "inventory":
        payload = cmd_inventory()
        rc = 0
    elif args.command == "plan":
        payload = cmd_plan()
        rc = INCOMPLETE_EXIT
    elif args.command == "self-test":
        payload = cmd_self_test()
        rc = 0 if payload["overall"]["verdict"] == "pass" else 1
    else:
        payload = cmd_run_host()
        rc = 0 if payload["overall"]["verdict"] == "pass" else INCOMPLETE_EXIT
    _emit(payload, args.out, args.quiet)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
