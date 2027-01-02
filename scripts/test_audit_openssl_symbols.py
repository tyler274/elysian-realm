#!/usr/bin/env python3
"""Offline unit tests for scripts/audit-openssl-symbols.py (`M67.3`, `DAB-3672`)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SCRIPT_PATH = Path(__file__).with_name("audit-openssl-symbols.py")
SPEC = importlib.util.spec_from_file_location("audit_openssl_symbols", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _add_str(buf: bytearray, text: str) -> int:
    off = len(buf)
    buf.extend(text.encode("utf-8"))
    buf.append(0)
    return off


def build_synthetic_elf64(
    needed: list[str],
    symbols: list[tuple[str, str, int]],
) -> bytes:
    """Build a minimal valid ELF64 LE image with PT_DYNAMIC, DYNSYM, and GNU verneed.

    Each tuple in `symbols` is `(name, version_name, shndx)`.
    """
    dynstr = bytearray(b"\x00")
    needed_offs = [_add_str(dynstr, lib) for lib in needed]

    # Collect unique non-empty version strings -> indices starting at 2
    ver_indices: dict[str, int] = {}
    for _, ver, _ in symbols:
        if ver and ver not in ver_indices:
            ver_indices[ver] = len(ver_indices) + 2

    symstr = bytearray(b"\x00")
    ver_name_offs = {ver: _add_str(symstr, ver) for ver in ver_indices}
    lib_file_off = _add_str(symstr, "libssl.so.3")

    # Symbol 0 is always STN_UNDEF
    dynsym = bytearray(24)
    versym = bytearray(struct.pack("<H", 0))
    for name, ver, shndx in symbols:
        name_off = _add_str(symstr, name)
        dynsym.extend(
            struct.pack("<IBBHQQ", name_off, 0x10, 0, shndx, 0, 0)
        )
        ver_idx = ver_indices.get(ver, 0)
        versym.extend(struct.pack("<H", ver_idx))

    # One Verneed header with vn_cnt Vernaux entries
    verneed = bytearray()
    if ver_indices:
        verneed.extend(struct.pack("<HHIII", 1, len(ver_indices), lib_file_off, 16, 0))
        items = list(ver_indices.items())
        for pos, (ver, idx) in enumerate(items):
            vna_next = 0 if pos == len(items) - 1 else 16
            verneed.extend(
                struct.pack("<IHHII", 0, 0, idx, ver_name_offs[ver], vna_next)
            )

    # Layout:
    # 0x000: ELF64 header (64 bytes)
    # 0x040: 2 program headers (112 bytes: PT_LOAD, PT_DYNAMIC)
    # 0x100: dynstr
    # aligned 8: dynamic table
    # aligned 8: symstr, dynsym, versym, verneed
    # aligned 8: section headers (5 sections: NULL, dynstr/symstr, dynsym, versym, verneed)
    blob = bytearray(0x100)
    dynstr_off = len(blob)
    blob.extend(dynstr)

    while len(blob) % 8 != 0:
        blob.append(0)
    dyn_off = len(blob)
    dyn_entries = [(1, off) for off in needed_offs]
    dyn_entries.append((5, dynstr_off))  # DT_STRTAB (vaddr == file offset)
    dyn_entries.append((10, len(dynstr)))  # DT_STRSZ
    dyn_entries.append((0, 0))  # DT_NULL
    for tag, val in dyn_entries:
        blob.extend(struct.pack("<QQ", tag, val))
    dyn_size = len(blob) - dyn_off

    while len(blob) % 8 != 0:
        blob.append(0)
    symstr_off = len(blob)
    blob.extend(symstr)

    while len(blob) % 8 != 0:
        blob.append(0)
    dynsym_off = len(blob)
    blob.extend(dynsym)

    while len(blob) % 2 != 0:
        blob.append(0)
    versym_off = len(blob)
    blob.extend(versym)

    while len(blob) % 4 != 0:
        blob.append(0)
    verneed_off = len(blob)
    blob.extend(verneed)

    while len(blob) % 8 != 0:
        blob.append(0)
    shoff = len(blob)

    def pack_shdr(
        sh_type: int,
        sh_offset: int,
        sh_size: int,
        sh_link: int = 0,
        sh_entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            0,
            sh_type,
            0,
            0,
            sh_offset,
            sh_size,
            sh_link,
            0,
            8,
            sh_entsize,
        )

    shdrs = [
        pack_shdr(0, 0, 0),  # 0: SHT_NULL
        pack_shdr(3, symstr_off, len(symstr)),  # 1: SHT_STRTAB
        pack_shdr(11, dynsym_off, len(dynsym), sh_link=1, sh_entsize=24),  # 2: SHT_DYNSYM
        pack_shdr(0x6FFFFFFF, versym_off, len(versym), sh_link=2, sh_entsize=2),  # 3: VERSYM
        pack_shdr(0x6FFFFFFE, verneed_off, len(verneed), sh_link=1, sh_entsize=0),  # 4: VERNEED
    ]
    for s in shdrs:
        blob.extend(s)

    # Program headers: PT_LOAD covering entire file, PT_DYNAMIC pointing at dyn_off
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, 0, 0, shoff, shoff, 0x1000
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, dyn_size, dyn_size, 8
    )
    blob[0x40 : 0x40 + 56] = ph_load
    blob[0x40 + 56 : 0x40 + 112] = ph_dyn

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,
        0,
        0x40,
        shoff,
        0,
        64,
        56,
        2,
        64,
        len(shdrs),
        0,
    )
    blob[0:64] = ehdr
    return bytes(blob)


class AuditOpensslSymbolsTest(unittest.TestCase):
    def test_synthetic_elf64_extraction_and_classification(self) -> None:
        elf = build_synthetic_elf64(
            needed=["libssl.so.3", "libcrypto.so.3", "libpam.so.0", "libc.so.6"],
            symbols=[
                ("SSL_connect", "OPENSSL_3.0.0", 0),
                ("EVP_DigestInit_ex", "OPENSSL_3.2.0", 0),
                ("ENGINE_by_id", "OPENSSL_3.0.0", 0),
                ("pam_start", "LIBPAM_1.0", 0),
                ("local_defined_ssl", "OPENSSL_3.0.0", 1),
                ("malloc", "", 0),
            ],
        )
        parsed = MOD.parse_elf64_openssl_demand(elf, "sample-bin")
        self.assertEqual(
            parsed["target_needed"],
            ["libcrypto.so.3", "libpam.so.0", "libssl.so.3"],
        )
        names = [s["name"] for s in parsed["symbols"]]
        self.assertEqual(
            names,
            ["ENGINE_by_id", "EVP_DigestInit_ex", "pam_start", "SSL_connect"],
        )
        report = MOD.build_report([parsed], "both")
        summary = report["summary"]
        self.assertEqual(summary["openssl_3_versions"], ["OPENSSL_3.0.0", "OPENSSL_3.2.0"])
        self.assertEqual(summary["deprecated_symbols"], ["ENGINE_by_id"])
        self.assertEqual(summary["rustls_openssl_compat_ssl_surface"], 1)
        self.assertEqual(summary["rustls_openssl_compat_crypto_gap"], 2)
        self.assertEqual(summary["rustyssl_ssl_surface"], 1)
        self.assertEqual(summary["rustyssl_crypto_surface"], 2)
        md = MOD.render_markdown(report)
        self.assertIn("OPENSSL_3.2.0", md)
        self.assertIn("`ENGINE_by_id`", md)

    def test_malformed_elf_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MOD.parse_elf64_openssl_demand(b"short", "bad")
        bad_magic = b"NOPE" + b"\x00" * 60
        with self.assertRaises(ValueError):
            MOD.parse_elf64_openssl_demand(bad_magic, "bad-magic")
        elf32 = b"\x7fELF\x01\x01\x01" + b"\x00" * 57
        with self.assertRaises(ValueError):
            MOD.parse_elf64_openssl_demand(elf32, "elf32")
        bad_phoff = bytearray(64)
        bad_phoff[0:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<Q", bad_phoff, 32, 9999)
        struct.pack_into("<HH", bad_phoff, 54, 56, 1)
        with self.assertRaises(ValueError):
            MOD.parse_elf64_openssl_demand(bytes(bad_phoff), "oob-phoff")

    def test_cli_json_fixture_and_fail_on_deprecated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(
                json.dumps(
                    {
                        "binaries": [
                            {
                                "path": "/usr/bin/app",
                                "dt_needed": ["libssl.so.3", "libcrypto.so.3"],
                                "symbols": [
                                    {"name": "SSL_read", "version": "OPENSSL_3.0.0"},
                                    {"name": "MD5_Init", "version": "OPENSSL_3.0.0"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = MOD.main(
                    ["--json-input", str(fixture), "--fail-on-deprecated", "--backend", "rustyssl"]
                )
            self.assertEqual(rc, 2)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(payload["summary"]["deprecated_symbols"], ["MD5_Init"])
            self.assertIn("rustyssl_crypto_surface", payload["summary"])
            self.assertNotIn("rustls_openssl_compat_ssl_surface", payload["summary"])

    def test_cli_elf_clean_and_atomic_output(self) -> None:
        elf = build_synthetic_elf64(
            needed=["libssl.so.3"],
            symbols=[("SSL_write", "OPENSSL_3.0.0", 0)],
        )
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "clean.elf"
            elf_path.write_bytes(elf)
            out_path = Path(tmp) / "report.md"
            rc = MOD.main(
                [
                    "--elf",
                    str(elf_path),
                    "--format",
                    "markdown",
                    "--fail-on-deprecated",
                    "--output",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            text = out_path.read_text(encoding="utf-8")
            self.assertIn("`SSL_write`", text)

    def test_symlinks_rejected_for_input_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_in = Path(tmp) / "real.json"
            real_in.write_text('{"binaries": []}', encoding="utf-8")
            link_in = Path(tmp) / "link.json"
            link_in.symlink_to(real_in)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_in = MOD.main(["--json-input", str(link_in)])
            self.assertEqual(rc_in, 1)
            self.assertIn("symlink", err_buf.getvalue())

            link_out = Path(tmp) / "out-link.json"
            link_out.symlink_to(real_in)
            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2):
                rc_out = MOD.main(["--json-input", str(real_in), "--output", str(link_out)])
            self.assertEqual(rc_out, 1)
            self.assertIn("symlink", err_buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
