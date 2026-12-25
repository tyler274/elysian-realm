#!/usr/bin/env python3
"""Oracle verifying SPIR-V 1.6 validity and live Vulkan Tensor/RT execution (DAB-750)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def validate_device_report(dev: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate one runner device JSON entry with honest unsupported handling."""
    errors: list[str] = []
    if "error" in dev:
        return False, [f"device probe error: {dev['error']}"]

    name = dev.get("name", "<unknown>")
    caps = dev.get("capabilities", {})

    cm = dev.get("coop_matrix_gemm")
    if cm is not None:
        status = cm.get("status")
        if status == "ok":
            max_err = float(cm.get("max_err", 999.0))
            if max_err > 1e-2:
                errors.append(f"{name}: coop_matrix_gemm max_err={max_err} > 0.01")
        elif status == "unsupported":
            pass
        else:
            errors.append(f"{name}: coop_matrix_gemm status={status!r} ({cm.get('reason')})")
    elif caps.get("coop_matrix_khr"):
        errors.append(f"{name}: missing coop_matrix_gemm result")

    rq = dev.get("ray_query_trace")
    if rq is not None:
        status = rq.get("status")
        if status == "ok":
            if rq.get("hit0_type") != 1:
                errors.append(f"{name}: ray_query hit0_type={rq.get('hit0_type')} != 1")
            t_err = float(rq.get("t_err", 999.0))
            if t_err >= 1e-3:
                errors.append(f"{name}: ray_query t_err={t_err} >= 0.001")
            if rq.get("hit1_type") != 0:
                errors.append(f"{name}: ray_query hit1_type={rq.get('hit1_type')} != 0")
        elif status == "unsupported":
            pass
        else:
            errors.append(f"{name}: ray_query_trace status={status!r} ({rq.get('reason')})")
    elif caps.get("ray_query_khr"):
        errors.append(f"{name}: missing ray_query_trace result")

    return len(errors) == 0, errors


def build_plan(runner: str, spirv_val: str | None, icds: list[str]) -> dict[str, Any]:
    return {
        "schema": "elysian-vk-hw-accel-oracle/v1",
        "runner": runner,
        "spirv_val": spirv_val,
        "icds": icds,
        "checks": [
            "dump-spv",
            "spirv-val --target-env vulkan1.3",
            "run-live (coop_matrix_gemm + ray_query_trace per ICD)",
        ],
    }


def run_self_test() -> dict[str, Any]:
    good_nv = {
        "name": "NVIDIA GeForce RTX 4090",
        "capabilities": {"coop_matrix_khr": True, "ray_query_khr": True},
        "coop_matrix_gemm": {"status": "ok", "max_err": 0.0},
        "ray_query_trace": {"status": "ok", "hit0_type": 1, "t_err": 0.0, "hit1_type": 0},
    }
    good_amd = {
        "name": "RADV RAPHAEL_MENDOCINO",
        "capabilities": {"coop_matrix_khr": False, "ray_query_khr": True},
        "coop_matrix_gemm": {"status": "unsupported", "reason": "no coop matrix"},
        "ray_query_trace": {"status": "ok", "hit0_type": 1, "t_err": 0.0, "hit1_type": 0},
    }
    bad_err = {
        "name": "BadGPU",
        "capabilities": {"coop_matrix_khr": True, "ray_query_khr": True},
        "coop_matrix_gemm": {"status": "ok", "max_err": 0.5},
        "ray_query_trace": {"status": "ok", "hit0_type": 0, "t_err": 2.0, "hit1_type": 1},
    }
    ok1, e1 = validate_device_report(good_nv)
    ok2, e2 = validate_device_report(good_amd)
    ok3, e3 = validate_device_report(bad_err)
    passed = ok1 and ok2 and not ok3 and len(e3) == 4
    return {
        "self_test": "ok" if passed else "fail",
        "details": {"nv": e1, "amd": e2, "bad_count": len(e3)},
    }


def run_oracle(
    runner: str,
    spirv_val: str,
    icds: list[str],
    ld_library_path: str | None,
) -> tuple[bool, dict[str, Any]]:
    env = os.environ.copy()
    if ld_library_path:
        prev = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{ld_library_path}:{prev}" if prev else ld_library_path

    report: dict[str, Any] = {"spirv_val": {}, "icds": {}, "all_ok": False}
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="vk-hw-accel-spv-") as td:
        dump = subprocess.run(
            [runner, "dump-spv", td],
            capture_output=True,
            text=True,
            check=False,
        )
        if dump.returncode != 0:
            report["spirv_val"] = {"status": "error", "stderr": dump.stderr.strip()}
            return False, report

        for spv_name in ("coop_matrix_gemm.spv", "ray_query_trace.spv"):
            spv_path = str(Path(td) / spv_name)
            val = subprocess.run(
                [spirv_val, "--target-env", "vulkan1.3", spv_path],
                capture_output=True,
                text=True,
                check=False,
            )
            ok = val.returncode == 0
            all_ok = all_ok and ok
            report["spirv_val"][spv_name] = {
                "ok": ok,
                "stderr": val.stderr.strip(),
            }

    for icd in icds:
        icd_env = env.copy()
        icd_env["VK_ICD_FILENAMES"] = icd
        proc = subprocess.run(
            [runner, "run-live"],
            capture_output=True,
            text=True,
            env=icd_env,
            check=False,
        )
        if proc.returncode != 0:
            all_ok = False
            report["icds"][icd] = {"ok": False, "errors": [proc.stderr.strip()]}
            continue
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            all_ok = False
            report["icds"][icd] = {"ok": False, "errors": [f"bad json: {exc}"]}
            continue
        dev_errors: list[str] = []
        devs = payload.get("devices", [])
        if not devs:
            dev_errors.append("no devices enumerated")
        for dev in devs:
            ok, errs = validate_device_report(dev)
            if not ok:
                dev_errors.extend(errs)
        icd_ok = len(dev_errors) == 0
        all_ok = all_ok and icd_ok
        report["icds"][icd] = {
            "ok": icd_ok,
            "errors": dev_errors,
            "devices": devs,
        }

    report["all_ok"] = all_ok
    return all_ok, report


DEFAULT_ICD_DIR = Path("/run/opengl-driver/share/vulkan/icd.d")


def discover_icds(icd_dir: str | Path | None = None) -> list[str]:
    """Discover Vulkan ICD manifests from ``ELYSIAN_VULKAN_ICD_DIR`` or default dir.

    Preserves multi-vendor enumeration (NVIDIA, AMD RADV, Lavapipe) without
    mutating global ``VK_ICD_FILENAMES``.
    """
    raw_dir = icd_dir if icd_dir is not None else os.environ.get("ELYSIAN_VULKAN_ICD_DIR")
    target = Path(raw_dir) if raw_dir else DEFAULT_ICD_DIR
    if not target.is_dir():
        return []
    return sorted(str(p) for p in target.glob("*.json"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Elysian Vulkan HW accel oracle (DAB-750)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--runner", default="elysian-vk-hw-accel-runner")
    p_plan.add_argument("--spirv-val", default=shutil.which("spirv-val"))
    p_plan.add_argument("--icd", action="append", default=[])

    sub.add_parser("self-test")

    p_run = sub.add_parser("run")
    p_run.add_argument("--runner", required=True)
    p_run.add_argument("--spirv-val", default=shutil.which("spirv-val"))
    p_run.add_argument("--ld-library-path", default=None)
    p_run.add_argument("--icd", action="append", default=[])

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        icds = args.icd or discover_icds()
        print(json.dumps(build_plan(args.runner, args.spirv_val, icds), indent=2))
        return 0
    if args.cmd == "self-test":
        res = run_self_test()
        print(json.dumps(res, indent=2))
        return 0 if res["self_test"] == "ok" else 1

    if not args.spirv_val:
        print(json.dumps({"all_ok": False, "error": "spirv-val not found"}))
        return 2
    icds = args.icd or discover_icds()
    if not icds:
        print(json.dumps({"all_ok": False, "error": "no Vulkan ICD JSON files found"}))
        return 2
    ok, report = run_oracle(args.runner, args.spirv_val, icds, args.ld_library_path)
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
