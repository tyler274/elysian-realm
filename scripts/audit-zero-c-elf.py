#!/usr/bin/env python3
"""Fail-closed ELF64 zero-C static linkage auditor (`DAB-615`, `M7.14`).

Inspects ELF64 little-endian binaries without external tools (`readelf` not
required) and fails if `PT_INTERP` or any forbidden C runtime `DT_NEEDED`
library is present.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
from typing import Any, Sequence

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10

FORBIDDEN_PREFIXES = (
    "libc.so",
    "libm.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libgcc_s.so",
    "libstdc++.so",
    "ld-linux",
    "ld-musl",
)


def _cstr(data: bytes) -> str:
    end = data.find(b"\x00")
    if end != -1:
        data = data[:end]
    return data.decode("utf-8", errors="replace")


def parse_elf64_link_info(data: bytes) -> dict[str, Any]:
    if len(data) < 64:
        raise ValueError("truncated ELF64 header")
    if data[:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ValueError("not a little-endian ELF64 binary")

    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phnum > 0 and phentsize < 56:
        raise ValueError(f"invalid phentsize: {phentsize}")
    if phoff + phentsize * phnum > len(data):
        raise ValueError("program header table extends past EOF")

    interp: str | None = None
    dyn_range: tuple[int, int] | None = None
    loads: list[tuple[int, int, int]] = []

    for i in range(phnum):
        base = phoff + i * phentsize
        p_type = struct.unpack_from("<I", data, base)[0]
        p_offset = struct.unpack_from("<Q", data, base + 8)[0]
        p_vaddr = struct.unpack_from("<Q", data, base + 16)[0]
        p_filesz = struct.unpack_from("<Q", data, base + 32)[0]
        if p_offset + p_filesz > len(data):
            raise ValueError("program segment extends past EOF")
        if p_type == PT_INTERP:
            interp = _cstr(data[p_offset : p_offset + p_filesz])
        elif p_type == PT_DYNAMIC:
            dyn_range = (p_offset, p_offset + p_filesz)
        elif p_type == PT_LOAD:
            loads.append((p_vaddr, p_filesz, p_offset))

    needed: list[str] = []
    if dyn_range is not None:
        dyn_start, dyn_end = dyn_range
        if (dyn_end - dyn_start) % 16 != 0:
            raise ValueError("PT_DYNAMIC size not a multiple of 16")
        strtab_vaddr: int | None = None
        strsz: int | None = None
        needed_offs: list[int] = []
        for off in range(dyn_start, dyn_end, 16):
            tag, val = struct.unpack_from("<QQ", data, off)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed_offs.append(val)
            elif tag == DT_STRTAB:
                strtab_vaddr = val
            elif tag == DT_STRSZ:
                strsz = val
        if needed_offs:
            if strtab_vaddr is None or strsz is None:
                raise ValueError("missing DT_STRTAB/DT_STRSZ")
            str_off: int | None = None
            for seg_vaddr, seg_filesz, seg_off in loads:
                if seg_vaddr <= strtab_vaddr < seg_vaddr + seg_filesz:
                    str_off = seg_off + (strtab_vaddr - seg_vaddr)
                    break
            if str_off is None or str_off + strsz > len(data):
                raise ValueError("DT_STRTAB out of bounds")
            strtab = data[str_off : str_off + strsz]
            for n_off in needed_offs:
                if n_off >= len(strtab):
                    raise ValueError("DT_NEEDED offset out of bounds")
                needed.append(_cstr(strtab[n_off:]))

    return {"interp": interp, "needed": needed}


def audit_binary(path: Path) -> dict[str, Any]:
    info = parse_elf64_link_info(path.read_bytes())
    reasons: list[str] = []
    if info["interp"] is not None:
        reasons.append(f"forbidden PT_INTERP: {info['interp']}")
    for lib in info["needed"]:
        if lib.startswith(FORBIDDEN_PREFIXES):
            reasons.append(f"forbidden C DT_NEEDED: {lib}")
    return {
        "path": str(path),
        "interp": info["interp"],
        "needed": info["needed"],
        "zero_c_static_ok": len(reasons) == 0,
        "reasons": reasons,
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="audit-zero-c-elf", description=__doc__.splitlines()[0])
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    results = []
    all_ok = True
    for raw in args.binaries:
        p = Path(raw)
        if not p.is_file():
            sys.stderr.write(f"audit-zero-c-elf: missing binary: {p}\n")
            return 2
        try:
            res = audit_binary(p)
        except ValueError as exc:
            res = {"path": str(p), "zero_c_static_ok": False, "reasons": [str(exc)]}
        results.append(res)
        if not res["zero_c_static_ok"]:
            all_ok = False

    if args.json:
        print(json.dumps({"ok": all_ok, "results": results}, indent=2))
    else:
        for res in results:
            status = "PASS" if res["zero_c_static_ok"] else "FAIL"
            print(f"{status}: {res['path']} ({'; '.join(res['reasons']) or 'static zero-C'})")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
