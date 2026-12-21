#!/usr/bin/env python3
"""Unit tests for `scripts/audit-zero-c-elf.py` (`DAB-615`)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "audit-zero-c-elf.py"
SPEC = importlib.util.spec_from_file_location("audit_zero_c_elf", SCRIPT)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _make_elf64(interp: bytes | None = None, needed: tuple[bytes, ...] = ()) -> bytes:
    ph_count = (1 if interp is not None else 0) + (2 if needed else 0)
    phoff = 64
    buf = bytearray(phoff + ph_count * 56)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2
    buf[5] = 1
    struct.pack_into("<Q", buf, 32, phoff)
    struct.pack_into("<HH", buf, 54, 56, ph_count)
    idx = 0
    if interp is not None:
        off = len(buf)
        buf.extend(interp + b"\x00")
        p = phoff + idx * 56
        struct.pack_into("<I", buf, p, 3)
        struct.pack_into("<Q", buf, p + 8, off)
        struct.pack_into("<Q", buf, p + 32, len(interp) + 1)
        idx += 1
    if needed:
        strtab = bytearray(b"\x00")
        offs = []
        for lib in needed:
            offs.append(len(strtab))
            strtab.extend(lib + b"\x00")
        str_off = len(buf)
        str_vaddr = 0x4000 + str_off
        buf.extend(strtab)
        dyn_off = len(buf)
        for n_off in offs:
            buf.extend(struct.pack("<QQ", 1, n_off))
        buf.extend(struct.pack("<QQ", 5, str_vaddr))
        buf.extend(struct.pack("<QQ", 10, len(strtab)))
        buf.extend(struct.pack("<QQ", 0, 0))
        dyn_sz = len(buf) - dyn_off
        p_load = phoff + idx * 56
        struct.pack_into("<I", buf, p_load, 1)
        struct.pack_into("<Q", buf, p_load + 8, str_off)
        struct.pack_into("<Q", buf, p_load + 16, str_vaddr)
        struct.pack_into("<Q", buf, p_load + 32, len(strtab))
        idx += 1
        p_dyn = phoff + idx * 56
        struct.pack_into("<I", buf, p_dyn, 2)
        struct.pack_into("<Q", buf, p_dyn + 8, dyn_off)
        struct.pack_into("<Q", buf, p_dyn + 32, dyn_sz)
    return bytes(buf)


class AuditZeroCElfTests(unittest.TestCase):
    def test_static_elf_passes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "static_bin"
            p.write_bytes(_make_elf64())
            res = MOD.audit_binary(p)
            self.assertTrue(res["zero_c_static_ok"])
            self.assertEqual(res["reasons"], [])

    def test_dynamic_libc_elf_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dyn_bin"
            p.write_bytes(_make_elf64(b"/lib64/ld-linux-x86-64.so.2", (b"libc.so.6",)))
            res = MOD.audit_binary(p)
            self.assertFalse(res["zero_c_static_ok"])
            self.assertEqual(len(res["reasons"]), 2)

    def test_truncated_rejected(self):
        with self.assertRaises(ValueError):
            MOD.parse_elf64_link_info(b"\x7fELF" + b"\x00" * 10)


if __name__ == "__main__":
    unittest.main()
