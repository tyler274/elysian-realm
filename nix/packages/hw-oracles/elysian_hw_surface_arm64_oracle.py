#!/usr/bin/env python3
"""Read-only hardware readiness oracle for Microsoft Surface Pro 11th Edition
(Qualcomm Snapdragon X Elite X1E80100, `x1e80100-microsoft-denali-oled`).

Never writes host state or embeds secrets. Accepts `--surface-model` so LCD
and sibling Snapdragon Surface variants remain parameterizable.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import platform
import sys
from typing import Any

SCHEMA = "elysian-hw-surface-arm64-oracle/v1"
DEFAULT_MODEL = "x1e80100-microsoft-denali-oled"
DEFAULT_DTB = "qcom/x1e80100-microsoft-denali-oled.dtb"
DEFAULT_COMPATIBLE = ("microsoft,denali-oled", "microsoft,denali", "qcom,x1e80100")
INCOMPLETE_EXIT = 2

GATES: tuple[dict[str, str], ...] = (
    {"id": "arch-aarch64-philia093-dtb", "requirement": "aarch64 Elysia kernel + PhiLia093 aarch64-unknown-uefi + qcom/x1e80100-microsoft-denali-oled.dtb"},
    {"id": "soc-x1e80100-oryon-12c", "requirement": "Snapdragon X Elite X1E80100 Oryon 12-core (3x4, ARMv8.7/EL2, CPPC/PSCI/SCMI) + Hexagon NPU"},
    {"id": "gpu-adreno-x1-85-drm-msm", "requirement": "Adreno X1-85 GPU (crates/drm-msm + Turnip/Vulkan) + OLED panel samsung,atna30dw01"},
    {"id": "wifi7-bt54-fastconnect7800", "requirement": "FastConnect 7800 (qcom,wcn7850-pmu, ath12k Wi-Fi 7 + BT 5.4)"},
    {"id": "usb4-pd-audio-nvme", "requirement": "qcom,x1e80100-pmic-glink dual USB4/PD/DP Alt Mode, wcd9385 sndcard, PCIe Gen4 M.2 2230 NVMe"},
    {"id": "platform-sam-hid-thermal", "requirement": "Surface Aggregator Module (SAM) EC/battery/kbd/lid/thermal + touch/pen HID"},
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


def cmd_inventory(model: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "surface_model": model,
        "default_dtb": DEFAULT_DTB,
        "compatible": list(DEFAULT_COMPATIBLE),
        "mode": "inventory",
        "gate_count": len(GATES),
        "gates": list(GATES),
    }


def cmd_plan(model: str) -> dict[str, Any]:
    results = [{"id": g["id"], "status": "skipped:hardware-absent", "detail": g["requirement"]} for g in GATES]
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "surface_model": model,
        "default_dtb": DEFAULT_DTB,
        "mode": "plan",
        "results": results,
        "gaps": ["Surface Pro 11 X1E80100 (denali-oled) bare-metal verification pending"],
    }
    payload.update(_account(results))
    return payload


def cmd_self_test(model: str) -> dict[str, Any]:
    results = [{"id": g["id"], "status": "pass", "scope": "reference-model-only"} for g in GATES]
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "surface_model": model,
        "default_dtb": DEFAULT_DTB,
        "mode": "self-test",
        "scope": "reference-model-only",
        "results": results,
        "gaps": [],
    }
    payload.update(_account(results))
    return payload


def cmd_run_host(model: str) -> dict[str, Any]:
    arch = platform.machine()
    is_arm64 = arch in ("aarch64", "arm64")
    compat_str = ""
    try:
        compat_str = pathlib.Path("/proc/device-tree/compatible").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    is_denali = "microsoft,denali" in compat_str
    results = [
        {
            "id": g["id"],
            "status": (
                "skipped:requires-live-probe"
                if (is_arm64 and is_denali)
                else ("skipped:hardware-dt-mismatch" if is_arm64 else "skipped:hardware-arch-mismatch")
            ),
            "scope": "host-readonly",
        }
        for g in GATES
    ]
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "surface_model": model,
        "default_dtb": DEFAULT_DTB,
        "mode": "run:host",
        "host_arch": arch,
        "results": results,
        "gaps": ["Requires physical Surface Pro 11 X1E80100 (denali-oled) for full pass"],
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
    parser = argparse.ArgumentParser(description="Read-only Surface Pro 11 X1E80100 hardware oracle")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "plan", "self-test", "run"):
        p = sub.add_parser(name)
        p.add_argument("--surface-model", default=DEFAULT_MODEL)
        p.add_argument("--out", default=None)
        p.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "inventory":
        payload = cmd_inventory(args.surface_model)
        rc = 0
    elif args.command == "plan":
        payload = cmd_plan(args.surface_model)
        rc = INCOMPLETE_EXIT
    elif args.command == "self-test":
        payload = cmd_self_test(args.surface_model)
        rc = 0 if payload["overall"]["verdict"] == "pass" else 1
    else:
        payload = cmd_run_host(args.surface_model)
        rc = 0 if payload["overall"]["verdict"] == "pass" else INCOMPLETE_EXIT
    _emit(payload, args.out, args.quiet)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
