#!/usr/bin/env python3
"""Fail-closed CUDA-over-Vulkan conformance baseline validator & ratchet (DAB-1456).

Covers external fixture suites:
- cuda_samples (upstream NVIDIA CUDA Samples)
- onnx_runtime_cuda_ep (ONNX Runtime CUDAExecutionProvider)
- pytorch_cuda_parity (PyTorch CUDA parity)
- voicebox_llm_inference (local Voicebox / LLM inference)

Uses argv lists with shell=False for read-only GPU probing and never fabricates
pass counts for unexecuted external suites.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "cuda-conformance-baseline/v1"
REQUIRED_HOST_CRATES = (
    "elysian-cuda-ecosystem",
    "elysian-onnx-cuda-conformance",
    "elysian-pytorch-cuda-conformance",
    "elysian-firstparty-gpu-conformance",
)
REQUIRED_EXTERNAL_SUITES = (
    "cuda_samples",
    "onnx_runtime_cuda_ep",
    "pytorch_cuda_parity",
    "voicebox_llm_inference",
)
ALLOWED_ABI_MODES = ("cu130", "legacy_11_12")
ALLOWED_STATUSES = ("executed", "hardware_blocked")
VULKAN_ICD_DIR = Path("/run/opengl-driver/share/vulkan/icd.d")


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def validate_baseline(doc: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["baseline root must be a JSON object"]
    if doc.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema {doc.get('schema')!r} (expected {SCHEMA_VERSION!r})")

    probe = doc.get("hardware_probe")
    if not isinstance(probe, dict):
        errors.append("missing hardware_probe object")
    else:
        for key in ("nvcc_present", "vulkaninfo_present"):
            if not isinstance(probe.get(key), bool):
                errors.append(f"hardware_probe.{key} must be a boolean")
        icds = probe.get("vulkan_icds_present")
        if not isinstance(icds, list) or not all(isinstance(i, str) and i for i in icds):
            errors.append("hardware_probe.vulkan_icds_present must be a list of strings")

    host_crates = doc.get("host_crates")
    if not isinstance(host_crates, dict):
        errors.append("missing host_crates object")
    else:
        for crate in REQUIRED_HOST_CRATES:
            entry = host_crates.get(crate)
            if not isinstance(entry, dict):
                errors.append(f"missing host crate entry: {crate}")
                continue
            for field in ("passed", "failed", "ignored"):
                if not _is_nonneg_int(entry.get(field)):
                    errors.append(f"host_crates.{crate}.{field} must be a non-negative integer")
        for extra in host_crates:
            if extra not in REQUIRED_HOST_CRATES:
                errors.append(f"unknown host crate entry: {extra}")

    ext = doc.get("external_suites")
    if not isinstance(ext, dict):
        errors.append("missing external_suites object")
    else:
        for suite in REQUIRED_EXTERNAL_SUITES:
            entry = ext.get(suite)
            if not isinstance(entry, dict):
                errors.append(f"missing external suite entry: {suite}")
                continue
            abi_modes = entry.get("abi_modes")
            if (
                not isinstance(abi_modes, list)
                or set(abi_modes) != set(ALLOWED_ABI_MODES)
                or len(abi_modes) != len(ALLOWED_ABI_MODES)
            ):
                errors.append(f"external_suites.{suite}.abi_modes must cover {ALLOWED_ABI_MODES}")
            status = entry.get("status")
            if status not in ALLOWED_STATUSES:
                errors.append(f"external_suites.{suite}.status invalid: {status!r}")
            for field in ("passed", "failed"):
                if not _is_nonneg_int(entry.get(field)):
                    errors.append(f"external_suites.{suite}.{field} must be a non-negative integer")
            if status == "executed":
                if not isinstance(entry.get("run_id"), str) or not entry["run_id"].strip():
                    errors.append(f"external_suites.{suite} executed without run_id")
                if not isinstance(entry.get("evidence"), str) or not entry["evidence"].strip():
                    errors.append(f"external_suites.{suite} executed without evidence")
            else:
                if (
                    not isinstance(entry.get("unverified_reason"), str)
                    or not entry["unverified_reason"].strip()
                ):
                    errors.append(f"external_suites.{suite} missing unverified_reason")
                if entry.get("passed", 0) != 0 or entry.get("failed", 0) != 0:
                    errors.append(
                        f"external_suites.{suite} cannot claim passed/failed when not executed"
                    )
        for extra in ext:
            if extra not in REQUIRED_EXTERNAL_SUITES:
                errors.append(f"unknown external suite entry: {extra}")
    return errors


def evaluate_ratchet(baseline: dict[str, Any], observed: dict[str, Any]) -> tuple[bool, list[str]]:
    errors = [f"baseline: {e}" for e in validate_baseline(baseline)]
    errors.extend(f"observed: {e}" for e in validate_baseline(observed))
    if errors:
        return False, errors

    for crate in REQUIRED_HOST_CRATES:
        b = baseline["host_crates"][crate]
        o = observed["host_crates"][crate]
        if o["passed"] < b["passed"]:
            errors.append(f"regression host_crates.{crate}: passed {o['passed']} < {b['passed']}")
        if o["failed"] > b["failed"]:
            errors.append(f"regression host_crates.{crate}: failed {o['failed']} > {b['failed']}")

    for suite in REQUIRED_EXTERNAL_SUITES:
        b = baseline["external_suites"][suite]
        o = observed["external_suites"][suite]
        if o["passed"] < b["passed"]:
            errors.append(
                f"regression external_suites.{suite}: passed {o['passed']} < {b['passed']}"
            )
        if o["failed"] > b["failed"]:
            errors.append(
                f"regression external_suites.{suite}: failed {o['failed']} > {b['failed']}"
            )
    return len(errors) == 0, errors


def probe_live_gpu() -> dict[str, Any]:
    gpu_info: dict[str, Any] = {
        "gpu_name": None,
        "compute_cap": None,
        "driver_version": None,
        "vram_mib": None,
        "nvcc_present": shutil.which("nvcc") is not None,
        "vulkaninfo_present": shutil.which("vulkaninfo") is not None,
        "vulkan_icds_present": [],
    }
    nvidia_smi = shutil.which("nvidia-smi")
    if nvidia_smi:
        proc = subprocess.run(
            [
                nvidia_smi,
                "--query-gpu=name,compute_cap,driver_version,memory.total",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parts = [p.strip() for p in proc.stdout.strip().splitlines()[0].split(",")]
            if len(parts) >= 4:
                gpu_info["gpu_name"] = parts[0]
                gpu_info["compute_cap"] = parts[1]
                gpu_info["driver_version"] = parts[2]
                if parts[3].isdigit():
                    gpu_info["vram_mib"] = int(parts[3])
    if VULKAN_ICD_DIR.is_dir():
        wanted = {"nvidia_icd.json", "radeon_icd.x86_64.json", "lvp_icd.x86_64.json"}
        gpu_info["vulkan_icds_present"] = sorted(
            p.name for p in VULKAN_ICD_DIR.iterdir() if p.name in wanted
        )
    return gpu_info


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CUDA-over-Vulkan conformance gate & ratchet")
    parser.add_argument("--baseline", default="tests/cuda-conformance-baseline.json")
    parser.add_argument("--observed", default=None)
    parser.add_argument("--check-baseline", action="store_true")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)

    if args.probe:
        print(json.dumps(probe_live_gpu(), indent=2, sort_keys=True))
        return 0

    baseline_doc = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    if args.check_baseline:
        errs = validate_baseline(baseline_doc)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print(f"cuda-conformance-baseline: OK ({args.baseline})")
        return 0

    if args.observed:
        observed_doc = json.loads(Path(args.observed).read_text(encoding="utf-8"))
        ok, errs = evaluate_ratchet(baseline_doc, observed_doc)
        if not ok:
            for e in errs:
                print(f"RATCHET FAIL: {e}", file=sys.stderr)
            return 1
        print("cuda-conformance-ratchet: PASS")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
