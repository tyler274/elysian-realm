#!/usr/bin/env python3
"""No-NVIDIA-GPU Mesa Lavapipe E2E oracle for elysian-cuda-vk (DAB-704).

Compiles `cuda_sdk_smoke.c`, links it against the built `libcuda.so.1`
(`elysian-cuda-vk`), forces Mesa Lavapipe CPU Vulkan ICD when requested,
executes real NVIDIA PTX kernels (`vector_add`, `vector_add_offset`, `saxpy`,
`int32_atomic_sum`, `shared_reduce`, `fill_2d`, `runtime_api`), and emits a
validated `elysian-cuda-vk-oracle/v1` JSON report.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


REQUIRED_KERNELS = (
    "vector_add",
    "vector_add_offset",
    "saxpy",
    "int32_atomic_sum",
    "shared_reduce",
    "fill_2d",
    "runtime_api",
)

DEVICE_RE = re.compile(r"^DEVICE:\s*(.+)$")
PASS_RE = re.compile(r"^PASS:\s*([a-zA-Z0-9_]+)(?:\s*\((.*)\))?$")
ALL_OK_MARKER = "ALL_CUDA_VK_SMOKE_TESTS_PASSED"


def find_lavapipe_icd() -> str | None:
    """Finds a Mesa Lavapipe Vulkan ICD JSON path on the host."""
    for env_key in ("ELYSIAN_LVP_ICD", "VK_ICD_FILENAMES"):
        val = os.environ.get(env_key)
        if val and "lvp_icd" in val and Path(val).is_file():
            return val
    candidates = [
        "/run/opengl-driver/share/vulkan/icd.d/lvp_icd.x86_64.json",
    ]
    candidates.extend(
        sorted(
            glob.glob("/nix/store/*-mesa-*/share/vulkan/icd.d/lvp_icd.x86_64.json"),
            reverse=True,
        )
    )
    for path in candidates:
        if Path(path).is_file():
            return path
    return None


def find_vulkan_loader_dir() -> str | None:
    """Finds a directory containing libvulkan.so.1."""
    for path in sorted(
        glob.glob("/nix/store/*-vulkan-loader-*/lib/libvulkan.so.1"), reverse=True
    ):
        if Path(path).is_file():
            return str(Path(path).parent)
    return None


def parse_smoke_output(stdout: str) -> dict[str, Any]:
    """Parses `cuda_sdk_smoke` stdout into an `elysian-cuda-vk-oracle/v1` report."""
    device = ""
    kernels: dict[str, dict[str, Any]] = {}
    saw_all_ok = False
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == ALL_OK_MARKER:
            saw_all_ok = True
            continue
        m_dev = DEVICE_RE.match(line)
        if m_dev:
            device = m_dev.group(1).strip()
            continue
        m_pass = PASS_RE.match(line)
        if m_pass:
            name = m_pass.group(1)
            detail = (m_pass.group(2) or "").strip()
            kernels[name] = {"ok": True, "detail": detail}
    all_ok = saw_all_ok and all(
        isinstance(kernels.get(k), dict) and kernels[k].get("ok") is True
        for k in REQUIRED_KERNELS
    )
    return {
        "schema": "elysian-cuda-vk-oracle/v1",
        "device": device,
        "all_ok": all_ok,
        "kernels": kernels,
    }


def validate_oracle_report(report: dict[str, Any]) -> list[str]:
    """Validates an `elysian-cuda-vk-oracle/v1` JSON report."""
    errors: list[str] = []
    if report.get("schema") != "elysian-cuda-vk-oracle/v1":
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    if report.get("all_ok") is not True:
        errors.append("all_ok is not True")
    kernels = report.get("kernels")
    if not isinstance(kernels, dict):
        errors.append("missing kernels object")
        return errors
    for name in REQUIRED_KERNELS:
        entry = kernels.get(name)
        if not isinstance(entry, dict):
            errors.append(f"missing kernel result: {name}")
            continue
        if entry.get("ok") is not True:
            errors.append(f"kernel {name} failed: {entry!r}")
    return errors


def run_oracle(
    lib_dir: Path,
    smoke_c: Path,
    *,
    force_lavapipe: bool = True,
    cc: str = "gcc",
) -> dict[str, Any]:
    """Compiles and runs `cuda_sdk_smoke.c` against `lib_dir/libcuda.so.1`."""
    lib_cuda = lib_dir / "libcuda.so.1"
    if not lib_cuda.is_file():
        alt = lib_dir / "libelysian_cuda_vk.so"
        if not alt.is_file():
            raise FileNotFoundError(
                f"missing libcuda.so.1 or libelysian_cuda_vk.so in {lib_dir}"
            )
        lib_cuda = alt

    if not smoke_c.is_file():
        raise FileNotFoundError(f"missing smoke test source: {smoke_c}")

    if shutil.which(cc) is None:
        raise FileNotFoundError(f"C compiler not found: {cc}")

    lvp_icd = find_lavapipe_icd() if force_lavapipe else None
    if force_lavapipe and lvp_icd is None:
        raise FileNotFoundError("Mesa Lavapipe ICD (lvp_icd.x86_64.json) not found")

    vk_lib_dir = find_vulkan_loader_dir()
    ld_paths = [str(lib_dir)]
    if vk_lib_dir:
        ld_paths.append(vk_lib_dir)
    if os.environ.get("LD_LIBRARY_PATH"):
        ld_paths.append(os.environ["LD_LIBRARY_PATH"])

    with tempfile.TemporaryDirectory(prefix="elysian-cuda-vk-oracle-") as tmpdir:
        tmp = Path(tmpdir)
        soname_link = tmp / "libcuda.so.1"
        so_link = tmp / "libcuda.so"
        shutil.copy2(lib_cuda, soname_link)
        so_link.symlink_to(soname_link)
        exe = tmp / "cuda_sdk_smoke"

        cmd_cc = [
            cc,
            "-O2",
            "-Wall",
            "-Wextra",
            "-std=c11",
            str(smoke_c),
            f"-L{tmp}",
            "-lcuda",
            "-lm",
            f"-Wl,-rpath,{tmp}",
            "-o",
            str(exe),
        ]
        subprocess.run(cmd_cc, check=True, capture_output=True, text=True)

        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = ":".join([str(tmp), *ld_paths])
        if lvp_icd:
            env["VK_ICD_FILENAMES"] = lvp_icd
            env["VK_DRIVER_FILES"] = lvp_icd
            env["ELYSIAN_CUDA_VK_MODE"] = "vulkan"

        proc = subprocess.run(
            [str(exe)],
            check=True,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        report = parse_smoke_output(proc.stdout)

    errors = validate_oracle_report(report)
    if errors:
        raise RuntimeError(f"oracle validation failed: {errors}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lib-dir",
        type=Path,
        required=True,
        help="Directory containing libcuda.so.1 / libelysian_cuda_vk.so",
    )
    parser.add_argument(
        "--smoke-c",
        type=Path,
        default=Path(__file__).resolve().parent / "cuda_sdk_smoke.c",
        help="Path to cuda_sdk_smoke.c",
    )
    parser.add_argument(
        "--no-lavapipe",
        action="store_true",
        help="Use default system Vulkan ICD instead of forcing Mesa Lavapipe",
    )
    parser.add_argument("--cc", default="gcc", help="C compiler binary")
    args = parser.parse_args(argv)

    report = run_oracle(
        args.lib_dir,
        args.smoke_c,
        force_lavapipe=not args.no_lavapipe,
        cc=args.cc,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
