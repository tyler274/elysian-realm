#!/usr/bin/env python3
"""No-NVIDIA-GPU Mesa Lavapipe + Khronos spirv-val E2E oracle for elysian-cuda-vk (DAB-735).

Compiles `cuda_sdk_smoke.c`, links it against the built `libcuda.so.1`
(`elysian-cuda-vk`), forces Mesa Lavapipe CPU Vulkan ICD when requested,
executes real NVIDIA PTX kernels (`vector_add`, `vector_add_offset`, `saxpy`,
`int32_atomic_sum`, `shared_reduce`, `fill_2d`, `sgemm_tiled`, `prefix_scan`,
`atomic_histogram`, `runtime_api`), runs Khronos `spirv-val --target-env vulkan1.3`
on 100% of dumped SPIR-V 1.5 modules, and emits a validated
`elysian-cuda-vk-oracle/v1` JSON report.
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
    "sgemm_tiled",
    "prefix_scan",
    "atomic_histogram",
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


def find_spirv_val() -> str | None:
    """Finds Khronos spirv-val on PATH or inside the Nix store."""
    on_path = shutil.which("spirv-val")
    if on_path:
        return on_path
    for path in sorted(
        glob.glob("/nix/store/*-spirv-tools-*/bin/spirv-val"), reverse=True
    ):
        if Path(path).is_file():
            return path
    return None


def run_spirv_val_dir(
    spv_dir: Path,
    *,
    spirv_val: str | None = None,
    target_env: str = "vulkan1.3",
    require_tool: bool = False,
) -> dict[str, Any]:
    """Validates every `.spv` file in `spv_dir` with Khronos `spirv-val`."""
    spv_files = sorted(spv_dir.glob("*.spv"))
    tool = spirv_val or find_spirv_val()
    if tool is None:
        if require_tool:
            raise FileNotFoundError("spirv-val not found (required by --require-spirv-val)")
        return {
            "tool": None,
            "target_env": target_env,
            "count": len(spv_files),
            "passed": 0,
            "failed": 0,
            "skipped": True,
            "ok": True,
            "failures": [],
        }

    passed = 0
    failures: list[dict[str, str]] = []
    for spv in spv_files:
        proc = subprocess.run(
            [tool, "--target-env", target_env, str(spv)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            passed += 1
        else:
            msg = (proc.stderr or proc.stdout).strip()
            failures.append({"module": spv.name, "error": msg})

    ok = len(spv_files) > 0 and len(failures) == 0
    return {
        "tool": tool,
        "target_env": target_env,
        "count": len(spv_files),
        "passed": passed,
        "failed": len(failures),
        "skipped": False,
        "ok": ok,
        "failures": failures,
    }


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


def validate_oracle_report(
    report: dict[str, Any], *, require_spirv_val: bool = False
) -> list[str]:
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

    sv = report.get("spirv_val")
    if sv is not None:
        if not isinstance(sv, dict):
            errors.append("spirv_val must be an object")
        else:
            if sv.get("ok") is not True:
                errors.append(f"spirv_val failed: {sv.get('failures')!r}")
            if require_spirv_val and (
                sv.get("skipped") is True
                or not isinstance(sv.get("count"), int)
                or isinstance(sv.get("count"), bool)
                or sv.get("count", 0) <= 0
            ):
                errors.append("spirv_val was skipped or validated 0 modules")
    elif require_spirv_val:
        errors.append("missing spirv_val summary")
    return errors


def run_oracle(
    lib_dir: Path,
    smoke_c: Path,
    *,
    force_lavapipe: bool = True,
    cc: str = "gcc",
    spirv_val: str | None = None,
    require_spirv_val: bool = False,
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
        spv_dir = tmp / "spv"
        spv_dir.mkdir()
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
        env["ELYSIAN_CUDA_VK_DUMP_SPV_DIR"] = str(spv_dir)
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
        sv_report = run_spirv_val_dir(
            spv_dir,
            spirv_val=spirv_val,
            require_tool=require_spirv_val,
        )
        report["spirv_val"] = sv_report
        if not sv_report["ok"]:
            report["all_ok"] = False

    errors = validate_oracle_report(report, require_spirv_val=require_spirv_val)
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
    parser.add_argument(
        "--spirv-val",
        default=None,
        help="Explicit path to Khronos spirv-val binary",
    )
    parser.add_argument(
        "--require-spirv-val",
        action="store_true",
        help="Fail closed if spirv-val is unavailable or validates 0 modules",
    )
    parser.add_argument("--cc", default="gcc", help="C compiler binary")
    args = parser.parse_args(argv)

    report = run_oracle(
        args.lib_dir,
        args.smoke_c,
        force_lavapipe=not args.no_lavapipe,
        cc=args.cc,
        spirv_val=args.spirv_val,
        require_spirv_val=args.require_spirv_val,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
