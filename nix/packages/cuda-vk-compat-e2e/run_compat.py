#!/usr/bin/env python3
"""Executes unmodified nvcc-built CUDA test binaries against elysian-cuda-vk
on Mesa Lavapipe (or a requested Vulkan ICD), compares outputs to CPU goldens,
and emits/checks `elysian-cuda-vk-compat-matrix/v1` (DAB-800).
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import ratchet_check

SCHEMA = ratchet_check.SCHEMA
LINKAGES = ("static", "shared")
PROGRAMS = (
    "vector_add",
    "saxpy",
    "shared_reduce",
    "warp_shuffle_reduce",
    "atomics_histogram",
    "fp16_math",
    "streams_events",
    "cuda_graphs",
    "unified_memory",
    "device_props",
    "cublas_gemm",
    "nvrtc_jit",
    "nvml_query",
    "sass_only_fail_closed",
)

MISSING_SONAME_RE = re.compile(
    r"error while loading shared libraries:\s*([^:\s]+):\s*cannot open shared object file"
)
MISSING_SYMBOL_RE = re.compile(r"undefined symbol:\s*([^\s:,]+)")
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def f16_roundtrip(val: float) -> float:
    """IEEE-754 binary16 round-trip using Python's struct 'e' format."""
    import struct

    return struct.unpack("<e", struct.pack("<e", val))[0]


def expected_values() -> dict[str, dict[str, Any]]:
    """Pure-Python CPU golden values matching corpus/*.cu."""
    # vector_add
    va_c = [i * 0.5 + (256 - i) * 0.25 for i in range(256)]
    # saxpy
    sx_y = [2.5 * ((i - 128) * 0.125) + i * 0.5 for i in range(256)]
    # shared_reduce
    sr_sum = sum(float(i + 1) for i in range(64))
    # warp_shuffle_reduce
    ws_sum = sum(float(i + 1) * 1.5 for i in range(32))
    # atomics_histogram
    hist = [0] * 16
    for i in range(256):
        hist[((i * 7 + 3) % 256) % 16] += 1
    # fp16_math
    fp16_out = [
        f16_roundtrip(
            f16_roundtrip((i % 8) * 0.5 + 1.0) * f16_roundtrip(1.5)
            + f16_roundtrip((i % 4) * 0.25)
        )
        for i in range(64)
    ]
    # streams_events
    se_sum = sum((i * 0.5) * 3.0 + 1.0 for i in range(128))
    # cuda_graphs
    cg = [float(i) + 2.0 * 7.0 for i in range(64)]
    # unified_memory
    um = [float(i) * 2.0 + 0.5 for i in range(128)]
    # cublas_gemm (column-major 4x4)
    a = [(i + 1) * 0.25 for i in range(16)]
    b = [((i * 3) % 7 + 1) * 0.5 for i in range(16)]
    c = [0.0] * 16
    ah = [f16_roundtrip(x) for x in a]
    bh = [f16_roundtrip(x) for x in b]
    ch = [0.0] * 16
    for row in range(4):
        for col in range(4):
            acc = 0.0
            acch = 0.0
            for kk in range(4):
                acc += a[row + kk * 4] * b[kk + col * 4]
                acch += ah[row + kk * 4] * bh[kk + col * 4]
            c[row + col * 4] = acc
            ch[row + col * 4] = acch
    # nvrtc_jit
    nv_y = [(i * 0.5) * 2.0 + 3.0 for i in range(64)]

    return {
        "vector_add": {
            "floats": {"SAMPLE_0": va_c[0], "SAMPLE_17": va_c[17], "SAMPLE_255": va_c[255], "SUM": sum(va_c)},
            "ints": {"N": 256},
            "tol": 1e-3,
        },
        "saxpy": {
            "floats": {"SAMPLE_0": sx_y[0], "SAMPLE_128": sx_y[128], "SAMPLE_255": sx_y[255], "SUM": sum(sx_y)},
            "ints": {"N": 256},
            "tol": 1e-3,
        },
        "shared_reduce": {
            "floats": {"SUM": sr_sum},
            "ints": {"N": 64},
            "tol": 1e-3,
        },
        "warp_shuffle_reduce": {
            "floats": {"SUM": ws_sum},
            "ints": {"N": 32},
            "tol": 1e-3,
        },
        "atomics_histogram": {
            "strings": {"BINS": ",".join(str(x) for x in hist)},
        },
        "fp16_math": {
            "floats": {"SAMPLE_0": fp16_out[0], "SAMPLE_7": fp16_out[7], "SUM": sum(fp16_out)},
            "ints": {"N": 64},
            "tol": 1e-2,
        },
        "streams_events": {
            "floats": {"SUM": se_sum},
            "ints": {"N": 128, "ELAPSED_NONNEG": 1},
            "tol": 1e-3,
        },
        "cuda_graphs": {
            "floats": {"SAMPLE_0": cg[0], "SAMPLE_63": cg[63], "SUM": sum(cg)},
            "ints": {"N": 64},
            "tol": 1e-3,
        },
        "unified_memory": {
            "floats": {"SAMPLE_0": um[0], "SAMPLE_127": um[127], "SUM": sum(um)},
            "ints": {"N": 128},
            "tol": 1e-3,
        },
        "cublas_gemm": {
            "floats": {
                "SGEMM_C0": c[0],
                "SGEMM_C15": c[15],
                "SGEMM_SUM": sum(c),
                "GEMMEX_C0": ch[0],
                "GEMMEX_SUM": sum(ch),
            },
            "tol": 1e-2,
        },
        "nvrtc_jit": {
            "floats": {"SAMPLE_0": nv_y[0], "SAMPLE_63": nv_y[63], "SUM": sum(nv_y)},
            "ints": {"N": 64},
            "tol": 1e-3,
        },
    }


def parse_kv_output(stdout: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()
    return kv


def classify_failure(returncode: int, stdout: str, stderr: str) -> tuple[str, str]:
    combined = f"{stderr}\n{stdout}".strip()
    lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    meaningful = [ln for ln in lines if "no version information available" not in ln]
    first_line = meaningful[0] if meaningful else (lines[0] if lines else f"exit {returncode}")

    m_so = MISSING_SONAME_RE.search(combined)
    if m_so:
        return f"missing_soname:{m_so.group(1)}", first_line

    m_sym = MISSING_SYMBOL_RE.search(combined)
    if m_sym:
        return f"undefined_symbol:{m_sym.group(1)}", first_line

    if "cuGetExportTable" in combined or "export table" in combined.lower():
        m_uuid = UUID_RE.search(combined)
        if m_uuid:
            return f"missing_export_table_uuid:{m_uuid.group(0)}", first_line
        return "missing_export_table", first_line

    if "CUDA_ERROR_NO_BINARY_FOR_GPU" in combined or "no kernel image" in combined.lower():
        return "no_binary_for_gpu", first_line

    if "UNEXPECTED_SUCCESS" in combined:
        return "unexpected_success", first_line

    if returncode < 0:
        sig_num = -returncode
        try:
            sig_name = signal.Signals(sig_num).name
        except ValueError:
            sig_name = f"SIG{sig_num}"
        return f"crash:{sig_name}", first_line

    if "failed:" in combined.lower():
        return "cuda_api_error", first_line

    return f"exit_{returncode}", first_line


def evaluate_result(program: str, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
    """Validates one binary execution against its CPU golden or fail-closed contract."""
    if program == "sass_only_fail_closed":
        kv = parse_kv_output(stdout)
        if returncode == 0 and kv.get("PROGRAM") == "sass_only_fail_closed" and "FAIL_CLOSED_ERROR" in kv:
            return {
                "status": "pass",
                "detail": f"{kv.get('FAIL_CLOSED_NAME', 'unknown')} ({kv['FAIL_CLOSED_ERROR']})",
            }
        reason, detail = classify_failure(returncode, stdout, stderr)
        return {"status": "xfail", "reason": reason, "detail": detail}

    if returncode != 0:
        reason, detail = classify_failure(returncode, stdout, stderr)
        return {"status": "xfail", "reason": reason, "detail": detail}

    kv = parse_kv_output(stdout)
    if kv.get("PROGRAM") != program:
        return {
            "status": "fail",
            "reason": "unexpected_program_marker",
            "detail": f"got PROGRAM={kv.get('PROGRAM')!r}",
        }

    if program == "device_props":
        try:
            count = int(kv["DEVICE_COUNT"])
            major = int(kv["MAJOR"])
            warp = int(kv["WARP_SIZE"])
            mem = int(kv["TOTAL_GLOBAL_MEM"])
            name = kv["NAME"]
        except (KeyError, ValueError) as exc:
            return {"status": "fail", "reason": "malformed_output", "detail": str(exc)}
        if count < 1 or major < 1 or warp != 32 or mem <= 0 or not name:
            return {
                "status": "fail",
                "reason": "invalid_device_props",
                "detail": f"count={count} major={major} warp={warp} mem={mem} name={name!r}",
            }
        return {"status": "pass", "detail": f"{name} cc={major}.{kv.get('MINOR', '0')}"}

    if program == "nvml_query":
        try:
            count = int(kv["DEVICE_COUNT"])
            mem_total = int(kv["MEM_TOTAL"])
            name = kv["NAME"]
            uuid = kv["UUID"]
            drv = kv["DRIVER_VERSION"]
        except (KeyError, ValueError) as exc:
            return {"status": "fail", "reason": "malformed_output", "detail": str(exc)}
        if count < 1 or mem_total <= 0 or not name or not uuid or not drv:
            return {
                "status": "fail",
                "reason": "invalid_nvml_props",
                "detail": f"count={count} mem={mem_total} name={name!r} uuid={uuid!r} drv={drv!r}",
            }
        return {"status": "pass", "detail": f"{name} drv={drv}"}

    golden = expected_values().get(program)
    if golden is None:
        return {"status": "fail", "reason": "no_golden", "detail": f"missing golden for {program}"}

    for k, exp in golden.get("ints", {}).items():
        if k not in kv:
            return {"status": "fail", "reason": "missing_field", "detail": f"missing {k}"}
        try:
            got = int(kv[k])
        except ValueError:
            return {"status": "fail", "reason": "malformed_int", "detail": f"{k}={kv[k]!r}"}
        if got != exp:
            return {"status": "fail", "reason": "golden_mismatch", "detail": f"{k}: got {got} != {exp}"}

    for k, exp in golden.get("strings", {}).items():
        got = kv.get(k)
        if got != exp:
            return {"status": "fail", "reason": "golden_mismatch", "detail": f"{k}: got {got!r} != {exp!r}"}

    tol = float(golden.get("tol", 1e-3))
    max_err = 0.0
    for k, exp in golden.get("floats", {}).items():
        if k not in kv:
            return {"status": "fail", "reason": "missing_field", "detail": f"missing {k}"}
        try:
            got = float(kv[k])
        except ValueError:
            return {"status": "fail", "reason": "malformed_float", "detail": f"{k}={kv[k]!r}"}
        if not math.isfinite(got):
            return {"status": "fail", "reason": "non_finite", "detail": f"{k}={got!r}"}
        err = abs(got - exp)
        if err > tol * max(1.0, abs(exp)):
            return {
                "status": "fail",
                "reason": "golden_mismatch",
                "detail": f"{k}: got {got} != {exp} (err={err:.4e})",
            }
        max_err = max(max_err, err)

    return {"status": "pass", "detail": f"max_err={max_err:.2e}"}


def find_lavapipe_icd() -> str | None:
    for env_key in ("ELYSIAN_LVP_ICD", "VK_ICD_FILENAMES", "VK_DRIVER_FILES"):
        val = os.environ.get(env_key)
        if val and "lvp_icd" in val and Path(val).is_file():
            return val
    candidates = [
        "/run/opengl-driver/share/vulkan/icd.d/lvp_icd.x86_64.json",
        "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json",
    ]
    candidates.extend(sorted(glob.glob("/usr/share/vulkan/icd.d/lvp_icd*.json")))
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
    override = os.environ.get("ELYSIAN_VK_LOADER_DIR")
    if override and (Path(override) / "libvulkan.so.1").is_file():
        return override
    for path in sorted(
        glob.glob("/nix/store/*-vulkan-loader-*/lib/libvulkan.so.1"), reverse=True
    ):
        if Path(path).is_file():
            return str(Path(path).parent)
    return None


def summarize(toolkits: dict[str, dict[str, dict[str, Any]]]) -> dict[str, int]:
    counts = {"pass": 0, "xfail": 0, "fail": 0, "total": 0}
    for linkages in toolkits.values():
        for progs in linkages.values():
            for entry in progs.values():
                counts[entry["status"]] += 1
                counts["total"] += 1
    return counts


def run_corpus_matrix(
    lib_dir: Path,
    corpora: dict[str, Path],
    *,
    force_lavapipe: bool = True,
    timeout: int = 30,
) -> dict[str, Any]:
    if not (lib_dir / "libcuda.so.1").is_file():
        raise FileNotFoundError(f"missing libcuda.so.1 in shim dir {lib_dir}")

    lvp_icd = find_lavapipe_icd() if force_lavapipe else None
    if force_lavapipe and lvp_icd is None:
        raise FileNotFoundError("Mesa Lavapipe ICD (lvp_icd*.json) not found")

    vk_lib_dir = find_vulkan_loader_dir()
    ld_paths = [str(lib_dir.resolve())]
    if vk_lib_dir:
        ld_paths.append(vk_lib_dir)

    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = ":".join(ld_paths)
    env["ELYSIAN_CUDA_VK_MODE"] = "vulkan"
    if lvp_icd:
        env["VK_ICD_FILENAMES"] = lvp_icd
        env["VK_DRIVER_FILES"] = lvp_icd

    toolkits: dict[str, dict[str, dict[str, Any]]] = {}
    for toolkit, corpus_dir in sorted(corpora.items()):
        toolkits[toolkit] = {}
        for linkage in LINKAGES:
            toolkits[toolkit][linkage] = {}
            for program in PROGRAMS:
                binary = corpus_dir / "bin" / linkage / program
                if not binary.is_file():
                    raise FileNotFoundError(f"missing corpus binary: {binary}")
                try:
                    proc = subprocess.run(
                        [str(binary)],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=timeout,
                    )
                    entry = evaluate_result(program, proc.returncode, proc.stdout, proc.stderr)
                except subprocess.TimeoutExpired:
                    entry = {"status": "xfail", "reason": f"timeout_{timeout}s", "detail": "timed out"}
                toolkits[toolkit][linkage][program] = entry

    return {
        "schema": SCHEMA,
        "generated_by": "nix/packages/cuda-vk-compat-e2e/run_compat.py",
        "toolkits": toolkits,
        "summary": summarize(toolkits),
    }


def parse_corpus_arg(raw: str) -> tuple[str, Path]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(f"expected <toolkit>=<path>, got {raw!r}")
    tk, p = raw.split("=", 1)
    return tk.strip(), Path(p.strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lib-dir", type=Path, required=True, help="Directory with shim SONAMEs")
    parser.add_argument(
        "--corpus",
        type=parse_corpus_arg,
        action="append",
        required=True,
        help="Toolkit corpus mapping <label>=<store_path> (repeatable)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Write matrix JSON to this path")
    parser.add_argument("--ratchet", type=Path, default=None, help="Baseline matrix JSON for ratchet check")
    parser.add_argument("--subset", action="store_true", help="Ratchet only toolkits in this run")
    parser.add_argument("--no-lavapipe", action="store_true", help="Use default Vulkan ICD")
    parser.add_argument("--timeout", type=int, default=30, help="Per-binary timeout in seconds")
    args = parser.parse_args(argv)

    corpora = dict(args.corpus)
    matrix = run_corpus_matrix(
        args.lib_dir,
        corpora,
        force_lavapipe=not args.no_lavapipe,
        timeout=args.timeout,
    )
    payload = json.dumps(matrix, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)

    s = matrix["summary"]
    print(
        f"compat-matrix: pass={s['pass']} xfail={s['xfail']} fail={s['fail']} total={s['total']}",
        file=sys.stderr,
    )

    if args.ratchet is not None:
        baseline = ratchet_check.load_matrix(args.ratchet)
        errors, improvements = ratchet_check.compare_matrices(
            baseline, matrix, subset=args.subset
        )
        for imp in improvements:
            print(f"IMPROVEMENT: {imp}", file=sys.stderr)
        if errors:
            for err in errors:
                print(f"RATCHET ERROR: {err}", file=sys.stderr)
            return 1
        print("ratchet: OK", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
