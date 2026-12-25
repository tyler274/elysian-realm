#!/usr/bin/env python3
"""Nightly real-world CUDA workload probe (llama.cpp + PyTorch wheel) (DAB-800).

Runs optional real-world CUDA consumers against elysian-cuda-vk on Mesa
Lavapipe and records honest pass/xfail results with the first missing SONAME,
symbol, or cuGetExportTable UUID. Never silently skips missing prerequisites
when explicitly requested via flags.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import run_compat


def probe_llama_cpp(
    llama_bin: Path,
    model_path: Path,
    env: dict[str, str],
    *,
    prompt: str = "Elysian",
    n_predict: int = 8,
    seed: int = 42,
    timeout: int = 120,
) -> dict[str, Any]:
    if not llama_bin.is_file():
        return {"status": "xfail", "reason": "missing_llama_bin", "detail": str(llama_bin)}
    if not model_path.is_file():
        return {"status": "xfail", "reason": "missing_gguf_model", "detail": str(model_path)}

    cmd_base = [
        str(llama_bin),
        "-m",
        str(model_path),
        "-p",
        prompt,
        "-n",
        str(n_predict),
        "--seed",
        str(seed),
        "--temp",
        "0",
        "--no-display-prompt",
    ]
    try:
        cpu_proc = subprocess.run(
            [*cmd_base, "-ngl", "0"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"status": "xfail", "reason": f"llama_cpu_timeout_{timeout}s", "detail": "CPU baseline timed out"}
    if cpu_proc.returncode != 0:
        reason, detail = run_compat.classify_failure(cpu_proc.returncode, cpu_proc.stdout, cpu_proc.stderr)
        return {"status": "xfail", "reason": f"llama_cpu_{reason}", "detail": detail}

    try:
        gpu_proc = subprocess.run(
            [*cmd_base, "-ngl", "99"],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"status": "xfail", "reason": f"llama_gpu_timeout_{timeout}s", "detail": "GPU shim run timed out"}
    if gpu_proc.returncode != 0:
        reason, detail = run_compat.classify_failure(gpu_proc.returncode, gpu_proc.stdout, gpu_proc.stderr)
        return {"status": "xfail", "reason": reason, "detail": detail}

    if gpu_proc.stdout.strip() == cpu_proc.stdout.strip():
        return {"status": "pass", "detail": "exact token match vs CPU"}
    return {
        "status": "xfail",
        "reason": "llama_output_mismatch",
        "detail": f"cpu={cpu_proc.stdout.strip()!r} gpu={gpu_proc.stdout.strip()!r}",
    }


def probe_pytorch(
    python_bin: Path,
    env: dict[str, str],
    *,
    timeout: int = 120,
) -> dict[str, Any]:
    if not python_bin.is_file():
        return {"status": "xfail", "reason": "missing_python_bin", "detail": str(python_bin)}
    snippet = (
        "import torch\n"
        "torch.manual_seed(42)\n"
        "a = torch.randn(16, 16, dtype=torch.float32)\n"
        "b = torch.randn(16, 16, dtype=torch.float32)\n"
        "cpu_c = a @ b\n"
        "assert torch.cuda.is_available(), 'torch.cuda.is_available() returned False'\n"
        "gpu_c = (a.cuda() @ b.cuda()).cpu()\n"
        "max_err = float((cpu_c - gpu_c).abs().max().item())\n"
        "print(f'MAX_ERR={max_err:.6e}')\n"
        "assert max_err < 1e-3, f'matmul max_err too high: {max_err}'\n"
    )
    try:
        proc = subprocess.run(
            [str(python_bin), "-c", snippet],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"status": "xfail", "reason": f"pytorch_timeout_{timeout}s", "detail": "PyTorch probe timed out"}
    if proc.returncode == 0:
        detail = next((ln.strip() for ln in proc.stdout.splitlines() if ln.startswith("MAX_ERR=")), "ok")
        return {"status": "pass", "detail": detail}
    reason, detail = run_compat.classify_failure(proc.returncode, proc.stdout, proc.stderr)
    return {"status": "xfail", "reason": reason, "detail": detail}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lib-dir", type=Path, required=True)
    parser.add_argument("--llama-bin", type=Path, default=None)
    parser.add_argument("--gguf-model", type=Path, default=None)
    parser.add_argument("--pytorch-python", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    lvp_icd = run_compat.find_lavapipe_icd()
    if lvp_icd is None:
        raise SystemExit("ERROR: Mesa Lavapipe ICD not found")

    vk_lib_dir = run_compat.find_vulkan_loader_dir()
    ld_paths = [str(args.lib_dir.resolve())]
    if vk_lib_dir:
        ld_paths.append(vk_lib_dir)

    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = ":".join(ld_paths)
    env["ELYSIAN_CUDA_VK_MODE"] = "vulkan"
    env["VK_ICD_FILENAMES"] = lvp_icd
    env["VK_DRIVER_FILES"] = lvp_icd

    report: dict[str, Any] = {
        "schema": "elysian-cuda-vk-real-world-probe/v1",
        "results": {},
    }
    if args.llama_bin is not None:
        report["results"]["llama_cpp"] = probe_llama_cpp(
            args.llama_bin,
            args.gguf_model or Path("/nonexistent.gguf"),
            env,
        )
    if args.pytorch_python is not None:
        report["results"]["pytorch"] = probe_pytorch(args.pytorch_python, env)

    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
