#!/usr/bin/env python3
"""Verify every symbol declared in crates/gpu/elysian-cuda-vk/abi/* is exported by src/*.rs
and validate committed CUDA ABI snapshots under abi/snapshots/cuda-*/.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = ROOT / "crates" / "elysian-cuda-vk" / "src"
ABI_DIR = ROOT / "crates" / "elysian-cuda-vk" / "abi"
SNAP_DIR = ABI_DIR / "snapshots"

EXPORT_RE = re.compile(
    r"#\[unsafe\(no_mangle\)\](?:\s*#\[[^\]]*\])*\s*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([A-Za-z0-9_]+)\s*\("
)
MACRO_STUB_RE = re.compile(r"\bunsupported_(?:cu|cuda)!\(\s*([A-Za-z0-9_]+)\s*\(")

REQUIRED_VER = (
    "libcuda.ver",
    "libcudart.ver",
    "libcublas.ver",
    "libnvrtc.ver",
    "libnvidia-ml.ver",
)
REQUIRED_DEF = (
    "nvcuda.def",
    "cudart64_110.def",
    "cudart64_12.def",
    "cudart64_13.def",
    "cublas64_11.def",
    "cublas64_12.def",
    "cublas64_13.def",
    "nvrtc64_112_0.def",
    "nvrtc64_120_0.def",
    "nvrtc64_130_0.def",
    "nvml.def",
)


def collect_rust_exports() -> set[str]:
    found: set[str] = set()
    for path in sorted(SRC_DIR.glob("*.rs")):
        text = path.read_text(encoding="utf-8")
        found.update(EXPORT_RE.findall(text))
        found.update(MACRO_STUB_RE.findall(text))
    return found


def parse_ver(path: pathlib.Path) -> set[str]:
    syms: set[str] = set()
    in_global = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "global:":
            in_global = True
            continue
        if line == "local:" or line.startswith("}"):
            in_global = False
            continue
        if in_global and line.endswith(";"):
            sym = line[:-1].strip()
            if sym and sym != "*":
                syms.add(sym)
    return syms


def parse_def(path: pathlib.Path) -> set[str]:
    syms: set[str] = set()
    in_exports = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "EXPORTS":
            in_exports = True
            continue
        if in_exports and line and not line.startswith(";"):
            syms.add(line.split()[0])
    return syms


def parse_macos(path: pathlib.Path) -> set[str]:
    syms: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("_"):
            raise ValueError(f"macOS export missing leading underscore: {line}")
        syms.add(line[1:])
    return syms


def check_snapshots() -> int:
    if not SNAP_DIR.is_dir():
        print(f"error: missing snapshot directory {SNAP_DIR}", file=sys.stderr)
        return 1
    dirs = sorted(p for p in SNAP_DIR.iterdir() if p.is_dir() and p.name.startswith("cuda-"))
    if not dirs:
        print("error: no cuda-* snapshots found", file=sys.stderr)
        return 1
    checked = 0
    for d in dirs:
        source_md = d / "SOURCE.md"
        if not source_md.is_file():
            print(f"error: missing {source_md}", file=sys.stderr)
            return 1
        layouts_p = d / "layouts.json"
        syms_p = d / "symbols.txt"
        if layouts_p.is_file():
            data = json.loads(layouts_p.read_text(encoding="utf-8"))
            size = int(data["cudaDeviceProp_size"])
            ver = int(data["cudart_version"])
            if ver >= 13000 and size != 1008:
                print(f"error: {d.name} expected cudaDeviceProp=1008, got {size}", file=sys.stderr)
                return 1
            if 12000 <= ver < 13000 and size != 1032:
                print(f"error: {d.name} expected cudaDeviceProp=1032, got {size}", file=sys.stderr)
                return 1
            if not syms_p.is_file() or not syms_p.read_text(encoding="utf-8").strip():
                print(f"error: {d.name} missing or empty symbols.txt", file=sys.stderr)
                return 1
            checked += 1
    print(f"check_abi_exports: snapshots ok ({checked} measured, {len(dirs) - checked} documented unavailable)")
    return 0


def main() -> int:
    rust_exports = collect_rust_exports()
    if not rust_exports:
        print("error: no #[unsafe(no_mangle)] exports found", file=sys.stderr)
        return 1

    missing_total = 0
    ver_union: set[str] = set()
    for name in REQUIRED_VER:
        p = ABI_DIR / name
        if not p.is_file():
            print(f"error: missing {p}", file=sys.stderr)
            return 1
        syms = parse_ver(p)
        ver_union |= syms
        missing = sorted(syms - rust_exports)
        if missing:
            print(f"error: {name} declares unexported symbols: {missing}", file=sys.stderr)
            missing_total += len(missing)

    def_union: set[str] = set()
    for name in REQUIRED_DEF:
        p = ABI_DIR / name
        if not p.is_file():
            print(f"error: missing {p}", file=sys.stderr)
            return 1
        syms = parse_def(p)
        def_union |= syms
        missing = sorted(syms - rust_exports)
        if missing:
            print(f"error: {name} declares unexported symbols: {missing}", file=sys.stderr)
            missing_total += len(missing)

    mac_path = ABI_DIR / "macos_exports.txt"
    if not mac_path.is_file():
        print(f"error: missing {mac_path}", file=sys.stderr)
        return 1
    mac_syms = parse_macos(mac_path)
    missing_mac = sorted(mac_syms - rust_exports)
    if missing_mac:
        print(f"error: macos_exports.txt declares unexported symbols: {missing_mac}", file=sys.stderr)
        missing_total += len(missing_mac)

    for label, group in (("ver", ver_union), ("def", def_union), ("macos", mac_syms)):
        if group != rust_exports:
            extra = sorted(rust_exports - group)
            print(f"error: {label} export files omit Rust exports: {extra}", file=sys.stderr)
            missing_total += len(extra)

    if missing_total:
        return 1
    if check_snapshots() != 0:
        return 1
    print(f"check_abi_exports: ok ({len(rust_exports)} symbols matched across .ver, .def, and macos_exports.txt)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
