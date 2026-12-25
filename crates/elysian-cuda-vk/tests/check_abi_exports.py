#!/usr/bin/env python3
"""Verify every symbol declared in crates/elysian-cuda-vk/abi/* is exported by src/*.rs."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = ROOT / "crates" / "elysian-cuda-vk" / "src"
ABI_DIR = ROOT / "crates" / "elysian-cuda-vk" / "abi"

EXPORT_RE = re.compile(
    r"#\[unsafe\(no_mangle\)\](?:\s*#\[[^\]]*\])*\s*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+([A-Za-z0-9_]+)\s*\("
)
REQUIRED_VER = (
    "libcuda.ver",
    "libcudart.ver",
    "libcublas.ver",
    "libnvrtc.ver",
    "libnvidia-ml.ver",
)
REQUIRED_DEF = (
    "nvcuda.def",
    "cudart64_12.def",
    "cublas64_12.def",
    "nvrtc64_120_0.def",
    "nvml.def",
)


def collect_rust_exports() -> set[str]:
    found: set[str] = set()
    for path in sorted(SRC_DIR.glob("*.rs")):
        found.update(EXPORT_RE.findall(path.read_text(encoding="utf-8")))
    return found


def parse_ver(path: pathlib.Path) -> set[str]:
    syms: set[str] = set()
    in_global = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "global:":
            in_global = True
            continue
        if line == "local:":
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
    print(f"check_abi_exports: ok ({len(rust_exports)} symbols matched across .ver, .def, and macos_exports.txt)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
