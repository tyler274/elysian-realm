#!/usr/bin/env python3
"""Unit tests for `elyos_link_audit` (`DAB-781`)."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import elyos_link_audit as mod  # noqa: E402


def make_elf64(comment: bytes | None, e_type: int = mod.ET_DYN) -> bytes:
    """Build a minimal little-endian ELF64 image with optional `.comment`."""
    names = b"\x00.shstrtab\x00" + (b".comment\x00" if comment is not None else b"")
    body = names + (comment or b"")
    ehsize = 64
    shentsize = 64
    names_off = ehsize
    comment_off = names_off + len(names)
    shoff = ehsize + len(body)
    sections = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    sections.append(struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, names_off, len(names), 0, 0, 1, 0))
    if comment is not None:
        sections.append(struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, comment_off, len(comment), 0, 0, 1, 1))
    shnum = len(sections)
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", e_type, 62, 1, 0, 0, shoff, 0, ehsize, 0, 0, shentsize, shnum, 1
    )
    return header + body + b"".join(sections)


class LinkAuditTests(unittest.TestCase):
    def test_parse_elyld_comment(self) -> None:
        data = make_elf64(b"GCC: (GNU) 16.2.0\x00Linker: ElyLD 1.0.0 (compatible with GNU linkers)\x00")
        e_type, comment = mod.read_elf_comment(data)
        self.assertEqual(e_type, mod.ET_DYN)
        self.assertTrue(mod.ELYLD_RE.search(comment))

    def test_non_elf_and_truncated(self) -> None:
        self.assertIsNone(mod.read_elf_comment(b"#!/bin/sh\n"))
        self.assertIsNone(mod.read_elf_comment(make_elf64(b"x")[:70]))

    def test_missing_comment_is_non_elyld(self) -> None:
        e_type, comment = mod.read_elf_comment(make_elf64(None))
        self.assertEqual(comment, b"")

    def test_audit_classifies_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "aaaa-good-1.0" / "bin"
            bad = root / "bbbb-bad-1.0" / "lib"
            seed = root / "cccc-glibc-2.44" / "lib"
            for d in (good, bad, seed):
                d.mkdir(parents=True)
            (good / "tool").write_bytes(make_elf64(b"Linker: ElyLD 1.0.0\x00", mod.ET_EXEC))
            (good / "script").write_text("#!/bin/sh\n")
            (good / "obj.o").write_bytes(make_elf64(b"Linker: GNU ld\x00", 1))
            (bad / "libx.so").write_bytes(make_elf64(b"Linker: GNU ld (GNU Binutils) 2.45\x00"))
            (seed / "libc.so.6").write_bytes(make_elf64(b"GCC\x00"))
            paths = [str(p.parent) for p in (good, bad, seed)]
            report = mod.audit(paths, mod.DEFAULT_SEED_PATTERNS)
            self.assertEqual(report["totals"], {"elf": 3, "elyld": 1, "non_elyld": 1, "seed_elf": 1})
            self.assertEqual(report["elyld_coverage_percent"], 50.0)
            self.assertEqual(len(report["non_elyld_files"]), 1)
            self.assertTrue(mod.check_gates(report, require_all=True, max_non_elyld=None))
            self.assertFalse(mod.check_gates(report, require_all=False, max_non_elyld=1))
            self.assertTrue(mod.check_gates(report, require_all=False, max_non_elyld=0))
            explicit = mod.audit(paths, (), seed_paths=[paths[1], paths[2]])
            self.assertFalse(mod.check_gates(explicit, require_all=True, max_non_elyld=None))

    def test_cli_report_cap_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "r.json"
            caps = Path(td) / "caps.json"
            rep.write_text(
                json.dumps(
                    {
                        "schema": mod.SCHEMA,
                        "totals": {"elf": 5, "elyld": 3, "non_elyld": 2, "seed_elf": 0},
                        "elyld_coverage_percent": 60.0,
                        "non_elyld_files": ["a", "b"],
                    }
                )
            )
            caps.write_text(json.dumps({"desktop": 2}))
            self.assertEqual(mod.main(["--report", str(rep), "--name", "desktop", "--cap-file", str(caps)]), 0)
            caps.write_text(json.dumps({"desktop": 1}))
            self.assertEqual(mod.main(["--report", str(rep), "--name", "desktop", "--cap-file", str(caps)]), 1)

    def test_shrink_only_and_freshness(self) -> None:
        self.assertEqual(mod.check_shrink_only({"desktop": 5}, {"desktop": 5}), [])
        self.assertTrue(mod.check_shrink_only({"desktop": 6}, {"desktop": 5}))
        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "r.json"
            rep.write_text(
                json.dumps(
                    {
                        "schema": mod.SCHEMA,
                        "drv_path": "/nix/store/aaaa-x.drv",
                        "totals": {"elf": 1, "elyld": 1, "non_elyld": 0, "seed_elf": 0},
                        "elyld_coverage_percent": 100.0,
                        "non_elyld_files": [],
                    }
                )
            )
            self.assertEqual(
                mod.main(["--report", str(rep), "--require-all-elyld", "--expect-drv-path", "/nix/store/aaaa-x.drv"]), 0
            )
            self.assertEqual(
                mod.main(["--report", str(rep), "--require-all-elyld", "--expect-drv-path", "/nix/store/bbbb-x.drv"]), 1
            )


if __name__ == "__main__":
    unittest.main()
