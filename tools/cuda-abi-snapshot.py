#!/usr/bin/env python3
"""Extract CUDA ABI symbol lists and struct layouts from toolkit headers.

Writes ONLY derived metadata (`symbols.txt`, `layouts.json`, `SOURCE.md`);
never copies NVIDIA header contents or binaries into the repository.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

SYMBOL_PATTERNS = {
    "libcuda": [
        ("cuda.h", re.compile(r"\bCUDAAPI\s+(cu[A-Za-z0-9_]+)\s*\(")),
    ],
    "libcudart": [
        ("cuda_runtime_api.h", re.compile(r"\bCUDARTAPI\s+(cuda[A-Za-z0-9_]+)\s*\(")),
    ],
    "libcublas": [
        ("cublas_api.h", re.compile(r"\bcublasStatus_t\s+CUBLASWINAPI\s+(cublas[A-Za-z0-9_]+)\s*\(")),
        ("cublas_v2.h", re.compile(r"\bcublasStatus_t\s+CUBLASWINAPI\s+(cublas[A-Za-z0-9_]+)\s*\(")),
        ("cublasLt.h", re.compile(r"\bcublasStatus_t\s+CUBLASWINAPI\s+(cublasLt[A-Za-z0-9_]+)\s*\(")),
    ],
    "libnvrtc": [
        ("nvrtc.h", re.compile(r"\bnvrtcResult\s+(nvrtc[A-Za-z0-9_]+)\s*\(")),
    ],
    "libnvidia-ml": [
        ("nvml.h", re.compile(r"\bnvmlReturn_t\s+DECLDIR\s+(nvml[A-Za-z0-9_]+)\s*\(")),
    ],
}

DEVICE_PROP_FIELDS = [
    "name",
    "uuid",
    "luid",
    "luidDeviceNodeMask",
    "totalGlobalMem",
    "sharedMemPerBlock",
    "regsPerBlock",
    "warpSize",
    "memPitch",
    "maxThreadsPerBlock",
    "maxThreadsDim",
    "maxGridSize",
    "totalConstMem",
    "major",
    "minor",
    "textureAlignment",
    "texturePitchAlignment",
    "multiProcessorCount",
    "integrated",
    "canMapHostMemory",
    "concurrentKernels",
    "ECCEnabled",
    "pciBusID",
    "pciDeviceID",
    "pciDomainID",
    "tccDriver",
    "asyncEngineCount",
    "unifiedAddressing",
    "memoryBusWidth",
    "l2CacheSize",
    "persistingL2CacheMaxSize",
    "maxThreadsPerMultiProcessor",
    "streamPrioritiesSupported",
    "globalL1CacheSupported",
    "localL1CacheSupported",
    "sharedMemPerMultiprocessor",
    "regsPerMultiprocessor",
    "managedMemory",
    "isMultiGpuBoard",
    "multiGpuBoardGroupID",
    "hostNativeAtomicSupported",
    "pageableMemoryAccess",
    "concurrentManagedAccess",
    "computePreemptionSupported",
    "canUseHostPointerForRegisteredMem",
    "cooperativeLaunch",
    "sharedMemPerBlockOptin",
    "pageableMemoryAccessUsesHostPageTables",
    "directManagedMemAccessFromHost",
    "maxBlocksPerMultiProcessor",
    "accessPolicyMaxWindowSize",
    "reservedSharedMemPerBlock",
]

OPT_DEPRECATED_FIELDS = [
    "clockRate",
    "deviceOverlap",
    "kernelExecTimeoutEnabled",
    "computeMode",
    "memoryClockRate",
    "singleToDoublePrecisionPerfRatio",
    "cooperativeMultiDeviceLaunch",
]


def extract_symbols(include_dirs: list[Path]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for lib, specs in SYMBOL_PATTERNS.items():
        found: set[str] = set()
        for header, pat in specs:
            for inc in include_dirs:
                p = inc / header
                if p.is_file():
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    found.update(pat.findall(text))
        out[lib] = sorted(found)
    return out


def probe_layouts(include_dirs: list[Path], cc: str) -> dict[str, object]:
    """Compile a tiny C probe against toolkit headers to emit exact ABI offsets."""
    # Detect which optional fields exist in this toolkit's cudaDeviceProp.
    inc_flags = [f"-I{d}" for d in include_dirs]
    with tempfile.TemporaryDirectory(prefix="cuda-snap-") as tmp:
        tmp_path = Path(tmp)
        present_optional: list[str] = []
        for field in OPT_DEPRECATED_FIELDS:
            probe_opt = tmp_path / f"opt_{field}.c"
            probe_opt.write_text(
                f"#include <stddef.h>\n#include <cuda_runtime_api.h>\n"
                f"const size_t x = offsetof(struct cudaDeviceProp, {field});\n",
                encoding="utf-8",
            )
            r = subprocess.run(
                [cc, "-fsyntax-only", *inc_flags, str(probe_opt)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if r.returncode == 0:
                present_optional.append(field)

        all_fields = DEVICE_PROP_FIELDS + present_optional
        lines = [
            "#include <stdio.h>",
            "#include <stddef.h>",
            "#include <cuda.h>",
            "#include <cuda_runtime_api.h>",
            "int main(void) {",
            '  printf("{\\n");',
            '  printf("  \\"cuda_version\\": %d,\\n", CUDA_VERSION);',
            '  printf("  \\"cudart_version\\": %d,\\n", CUDART_VERSION);',
            '  printf("  \\"cudaDeviceProp_size\\": %zu,\\n", sizeof(struct cudaDeviceProp));',
            '  printf("  \\"CUuuid_size\\": %zu,\\n", sizeof(CUuuid));',
            '  printf("  \\"cudaPointerAttributes_size\\": %zu,\\n", sizeof(struct cudaPointerAttributes));',
            '  printf("  \\"cudaDeviceProp_offsets\\": {\\n");',
        ]
        for i, field in enumerate(all_fields):
            comma = "," if i + 1 < len(all_fields) else ""
            lines.append(
                f'  printf("    \\"{field}\\": %zu{comma}\\n", offsetof(struct cudaDeviceProp, {field}));'
            )
        lines.extend([
            '  printf("  }\\n");',
            '  printf("}\\n");',
            "  return 0;",
            "}",
        ])
        probe_c = tmp_path / "probe.c"
        probe_bin = tmp_path / "probe"
        probe_c.write_text("\n".join(lines) + "\n", encoding="utf-8")
        subprocess.run([cc, *inc_flags, str(probe_c), "-o", str(probe_bin)], check=True)
        res = subprocess.run([str(probe_bin)], check=True, capture_output=True, text=True)
        return json.loads(res.stdout)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version-label", required=True, help="Snapshot dir label, e.g. 13.5")
    ap.add_argument("--include-dir", action="append", required=True, type=Path)
    ap.add_argument("--source-desc", required=True, help="Provenance line for SOURCE.md")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--cc", default="gcc")
    args = ap.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    symbols = extract_symbols(args.include_dir)
    layouts = probe_layouts(args.include_dir, args.cc)

    sym_lines = []
    for lib in sorted(symbols):
        for sym in symbols[lib]:
            sym_lines.append(f"{lib}:{sym}")
    (out_dir / "symbols.txt").write_text("\n".join(sym_lines) + "\n", encoding="utf-8")
    (out_dir / "layouts.json").write_text(
        json.dumps(layouts, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    counts = ", ".join(f"{k}={len(v)}" for k, v in sorted(symbols.items()))
    source_md = (
        f"# CUDA {args.version_label} ABI Snapshot\n\n"
        f"- Source: {args.source_desc}\n"
        f"- `CUDA_VERSION`: `{layouts['cuda_version']}`\n"
        f"- `CUDART_VERSION`: `{layouts['cudart_version']}`\n"
        f"- `sizeof(cudaDeviceProp)`: `{layouts['cudaDeviceProp_size']}`\n"
        f"- Extracted symbols: {counts}\n\n"
        "Only derived symbol names and numeric struct offsets are committed; "
        "no vendor headers or binaries are stored in this repository.\n"
    )
    (out_dir / "SOURCE.md").write_text(source_md, encoding="utf-8")
    print(f"wrote {out_dir}: {len(sym_lines)} symbols ({counts}), cudaDeviceProp={layouts['cudaDeviceProp_size']}B")


if __name__ == "__main__":
    main()
