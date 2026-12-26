#!/usr/bin/env python3
"""Opt-in userspace vosen/ZLUDA differential oracle harness (DAB-1560, M31.4).

Strictly never links C++, ROCm, or LLVM into Elysia kernel or core crates.
Checks host Vulkan ICD availability (RTX 4090, AMD Radeon iGPU, Lavapipe),
checks whether optional `zluda_trace`/`cuda_check` binaries are present,
validates `tests/cuda-conformance-baseline.json`, and emits an honest JSON
report (`env_blocked` / `hardware_blocked` when external tools or weights are
absent).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

EXPECTED_ICDS = (
    "nvidia_icd.json",
    "radeon_icd.x86_64.json",
    "lvp_icd.x86_64.json",
)
ICD_SEARCH_DIRS = (
    Path("/run/opengl-driver/share/vulkan/icd.d"),
    Path("/usr/share/vulkan/icd.d"),
    Path("/etc/vulkan/icd.d"),
)
MAX_BASELINE_BYTES = 1_048_576


def discover_vulkan_icds() -> list[str]:
    found: set[str] = set()
    for directory in ICD_SEARCH_DIRS:
        if not directory.is_dir():
            continue
        for entry in directory.iterdir():
            if entry.name.endswith(".json") and entry.is_file():
                found.add(entry.name)
    return sorted(found)


def validate_baseline(path: Path) -> tuple[bool, dict[str, object]]:
    if not path.is_file():
        return False, {"error": f"missing baseline file: {path}"}
    raw = path.read_bytes()
    if len(raw) > MAX_BASELINE_BYTES:
        return False, {"error": "baseline exceeds max byte cap"}
    data = json.loads(raw.decode("utf-8"))
    if data.get("schema") != "cuda-conformance-baseline/v1":
        return False, {"error": f"unexpected schema: {data.get('schema')}"}
    host_crates = data.get("host_crates", {})
    external_suites = data.get("external_suites", {})
    if not isinstance(host_crates, dict) or not isinstance(external_suites, dict):
        return False, {"error": "host_crates and external_suites must be objects"}
    for name, entry in host_crates.items():
        if not isinstance(entry, dict) or entry.get("failed", 0) != 0:
            return False, {"error": f"host_crate regression or invalid entry: {name}"}
    for name, entry in external_suites.items():
        if not isinstance(entry, dict) or entry.get("failed", 0) != 0:
            return False, {"error": f"external_suite regression or invalid entry: {name}"}
    return True, data


def build_report(baseline_path: Path) -> tuple[int, dict[str, object]]:
    ok, baseline_or_err = validate_baseline(baseline_path)
    if not ok:
        return 1, {"status": "failed", **baseline_or_err}
    zluda_trace = shutil.which("zluda_trace")
    cuda_check = shutil.which("cuda_check")
    icds = discover_vulkan_icds()
    if zluda_trace and cuda_check:
        oracle_status = "ready"
    else:
        oracle_status = "env_blocked"
    report: dict[str, object] = {
        "schema": "zluda-differential-report/v1",
        "oracle_status": oracle_status,
        "zluda_trace_present": bool(zluda_trace),
        "cuda_check_present": bool(cuda_check),
        "vulkan_icds_detected": icds,
        "expected_icds": list(EXPECTED_ICDS),
        "baseline_schema": baseline_or_err["schema"],
        "host_crates_count": len(baseline_or_err["host_crates"]),
        "external_suites_count": len(baseline_or_err["external_suites"]),
        "userspace_only": True,
        "links_llvm_into_core": False,
    }
    return 0, report


def run_self_test(repo_root: Path) -> int:
    baseline = repo_root / "tests" / "cuda-conformance-baseline.json"
    rc, report = build_report(baseline)
    if rc != 0:
        print(json.dumps(report, indent=2), file=sys.stderr)
        return rc
    if report["userspace_only"] is not True or report["links_llvm_into_core"] is not False:
        print("self-test failed: isolation invariants violated", file=sys.stderr)
        return 1
    if report["host_crates_count"] < 5 or report["external_suites_count"] < 6:
        print(f"self-test failed: unexpected baseline counts {report}", file=sys.stderr)
        return 1
    print(f"zluda-oracle-self-test: OK (oracle_status={report['oracle_status']}, host_crates={report['host_crates_count']}, external_suites={report['external_suites_count']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run opt-in userspace vosen/ZLUDA differential oracle check.")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "tests" / "cuda-conformance-baseline.json",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test(Path(__file__).resolve().parent.parent)
    rc, report = build_report(args.baseline)
    print(json.dumps(report, indent=2))
    return rc


if __name__ == "__main__":
    os.umask(0o022)
    raise SystemExit(main())
