#!/usr/bin/env python3
"""Cross-vendor Vulkan GPU verification and benchmark runner for elysian-cuda-vk.

Runs the compiled `hw_gpu_cross_vendor` and `fail_closed_cpu` integration test
binaries in isolated subprocesses against each installed Vulkan ICD
(NVIDIA, AMD RADV, Mesa Lavapipe) and writes a JSON comparison report.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_ICD_DIR = Path("/run/opengl-driver/share/vulkan/icd.d")

KNOWN_ICD_MAP: list[tuple[str, str, str]] = [
    ("nvidia", "nvidia", "nvidia_icd.json"),
    ("amd", "amd", "radeon_icd.x86_64.json"),
    ("lavapipe", "lavapipe", "lvp_icd.x86_64.json"),
]

DEFAULT_ICDS: list[tuple[str, str, str]] = [
    (label, mode, str(DEFAULT_ICD_DIR / filename)) for label, mode, filename in KNOWN_ICD_MAP
]


def discover_default_icds(icd_dir: str | Path | None = None) -> list[tuple[str, str, str]]:
    """Build per-backend ICD tuples from ``ELYSIAN_VULKAN_ICD_DIR`` or the default dir.

    Does not mutate global ``VK_ICD_FILENAMES``; each benchmark subprocess receives
    its own ICD path in an isolated environment copy.
    """
    raw_dir = icd_dir if icd_dir is not None else os.environ.get("ELYSIAN_VULKAN_ICD_DIR")
    base = Path(raw_dir) if raw_dir else DEFAULT_ICD_DIR
    return [(label, mode, str(base / filename)) for label, mode, filename in KNOWN_ICD_MAP]

BENCH_PREFIX = "BENCH_JSON:"
CACHE_RE = re.compile(r'PIPELINE_CACHE path="[^"]+" bytes=(\d+)')


def parse_bench_output(stdout: str) -> dict[str, Any]:
    """Extract the `BENCH_JSON:` record from `hw_gpu_cross_vendor` stdout."""
    for line in stdout.splitlines():
        if line.startswith(BENCH_PREFIX):
            payload = line[len(BENCH_PREFIX) :].strip()
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise ValueError("BENCH_JSON payload must be a JSON object")
            return data
    raise ValueError("missing BENCH_JSON line in test stdout")


def parse_cache_bytes(stdout: str) -> int:
    match = CACHE_RE.search(stdout)
    return int(match.group(1)) if match else 0


def find_test_binary(target_dir: Path, prefix: str) -> Path:
    pattern = f"build/elysian-cuda-vk/*/out/{prefix}-*"
    candidates = [
        p
        for p in sorted(target_dir.glob(pattern))
        if p.is_file() and os.access(p, os.X_OK) and p.suffix == ""
    ]
    if not candidates:
        raise FileNotFoundError(
            f"no executable matching {prefix}-* under {target_dir}/build/elysian-cuda-vk"
        )
    return candidates[-1]


def run_icd_case(
    hw_bin: Path,
    label: str,
    backend_mode: str,
    icd_path: str,
    cache_dir: Path,
) -> dict[str, Any]:
    if not Path(icd_path).is_file():
        return {"label": label, "icd": icd_path, "status": "missing_icd"}

    cache_file = cache_dir / f"{label}.vkcache"
    env = os.environ.copy()
    env["VK_ICD_FILENAMES"] = icd_path
    env["ELYSIAN_CUDA_VK_BACKEND"] = backend_mode
    env["ELYSIAN_CUDA_VK_BENCH"] = "1"
    env["ELYSIAN_CUDA_VK_PIPELINE_CACHE"] = str(cache_file)

    proc = subprocess.run(
        [str(hw_bin), "--nocapture"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "label": label,
            "icd": icd_path,
            "backend_mode": backend_mode,
            "status": "failed",
            "returncode": proc.returncode,
            "stderr_tail": proc.stderr[-1000:],
            "stdout_tail": proc.stdout[-1000:],
        }

    metrics = parse_bench_output(proc.stdout)
    metrics["label"] = label
    metrics["icd"] = icd_path
    metrics["backend_mode"] = backend_mode
    metrics["status"] = "ok"
    metrics["pipeline_cache_file_bytes"] = (
        cache_file.stat().st_size if cache_file.exists() else parse_cache_bytes(proc.stdout)
    )
    return metrics


def run_fail_closed_case(
    fc_bin: Path,
    label: str,
    backend_mode: str,
    icd_path: str,
) -> dict[str, Any]:
    if not Path(icd_path).is_file():
        return {"label": label, "status": "missing_icd"}
    env = os.environ.copy()
    env["VK_ICD_FILENAMES"] = icd_path
    env["ELYSIAN_CUDA_VK_BACKEND"] = backend_mode
    proc = subprocess.run(
        [str(fc_bin), "--ignored", "--nocapture"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "label": label,
        "backend_mode": backend_mode,
        "icd": icd_path,
        "status": "ok" if proc.returncode == 0 else "failed",
        "returncode": proc.returncode,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path("target/release"),
        help="Cargo target profile directory containing compiled integration tests",
    )
    parser.add_argument(
        "--hw-bin",
        type=Path,
        default=None,
        help="Explicit path to hw_gpu_cross_vendor test binary",
    )
    parser.add_argument(
        "--fc-bin",
        type=Path,
        default=None,
        help="Explicit path to fail_closed_cpu test binary",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path for JSON report",
    )
    args = parser.parse_args(argv)

    hw_bin = args.hw_bin or find_test_binary(args.target_dir, "hw_gpu_cross_vendor")
    fc_bin = args.fc_bin or find_test_binary(args.target_dir, "fail_closed_cpu")

    icds = discover_default_icds()
    results: list[dict[str, Any]] = []
    fail_closed: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="elysian-cuda-vk-bench-") as tmp:
        cache_dir = Path(tmp)
        for label, mode, icd_path in icds:
            results.append(run_icd_case(hw_bin, label, mode, icd_path, cache_dir))

    lvp_icd = icds[-1][2]
    for label, mode in [
        ("hardware_only_rejects_lvp", "hardware-only"),
        ("nvidia_rejects_lvp", "nvidia"),
    ]:
        fail_closed.append(run_fail_closed_case(fc_bin, label, mode, lvp_icd))

    report = {
        "schema": "elysian-cuda-vk-hw-bench/v1",
        "backends": results,
        "fail_closed": fail_closed,
    }
    ok_backends = sum(1 for r in results if r["status"] == "ok")
    failed_backends = sum(1 for r in results if r["status"] == "failed")
    failed_fc = sum(1 for r in fail_closed if r["status"] == "failed")
    report["summary"] = {
        "ok_backends": ok_backends,
        "failed_backends": failed_backends,
        "failed_fail_closed": failed_fc,
        "all_ok": ok_backends > 0 and failed_backends == 0 and failed_fc == 0,
    }

    encoded = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 0 if report["summary"]["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
