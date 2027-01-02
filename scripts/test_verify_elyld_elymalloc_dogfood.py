#!/usr/bin/env python3
"""Offline unit tests for scripts/verify-elyld-elymalloc-dogfood.py (DAB-3678)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "verify_elyld_elymalloc_dogfood",
    ROOT / "scripts" / "verify-elyld-elymalloc-dogfood.py",
)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _build_elf64(comment: bytes | None) -> bytes:
    """Build a minimal valid little-endian ELF64 with optional `.comment`."""
    shstrtab = b"\x00.shstrtab\x00" + (b".comment\x00" if comment is not None else b"")
    shnum = 3 if comment is not None else 2
    sh_off = 64
    sh_size = shnum * 64
    cursor = sh_off + sh_size
    str_off = cursor
    cursor += len(shstrtab)
    com_off = cursor
    com_data = comment or b""

    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0,  # e_entry
        0,  # e_phoff
        sh_off,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        shnum,  # e_shnum
        1,  # e_shstrndx
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, str_off, len(shstrtab), 0, 0, 1, 0)
    out = bytearray(ehdr + sh_null + sh_str)
    if comment is not None:
        sh_com = struct.pack("<IIQQQQIIQQ", 11, 1, 0x30, 0, com_off, len(com_data), 0, 0, 1, 1)
        out.extend(sh_com)
    out.extend(shstrtab)
    out.extend(com_data)
    return bytes(out)


class VerifyDogfoodTests(unittest.TestCase):
    def test_elf64_elyld_provenance_pass_and_fail_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "good.elf"
            good.write_bytes(_build_elf64(b"ElyLD 1.1.1 (pure-rust)\x00"))
            self.assertEqual(MOD.verify_elyld_binary(good)["verdict"], "pass")

            gnu = root / "gnu.elf"
            gnu.write_bytes(_build_elf64(b"GNU ld (GNU Binutils) 2.43\x00"))
            self.assertEqual(MOD.verify_elyld_binary(gnu)["verdict"], "fail")

            mixed = root / "mixed.elf"
            mixed.write_bytes(_build_elf64(b"ElyLD 1.1.1\x00ld.bfd fallback\x00"))
            self.assertEqual(MOD.verify_elyld_binary(mixed)["verdict"], "fail")

            nocom = root / "nocom.elf"
            nocom.write_bytes(_build_elf64(None))
            self.assertEqual(MOD.verify_elyld_binary(nocom)["verdict"], "fail")

            not_elf = root / "text.bin"
            not_elf.write_text("not an elf\n", encoding="utf-8")
            self.assertEqual(MOD.verify_elyld_binary(not_elf)["verdict"], "fail")

            sym = root / "sym.elf"
            sym.symlink_to(good)
            self.assertEqual(MOD.verify_elyld_binary(sym)["verdict"], "fail")

    def test_proc_maps_and_daemon_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc = Path(td) / "proc"
            p1 = proc / "101"
            p1.mkdir(parents=True)
            (p1 / "comm").write_text("elysian-journal\n", encoding="utf-8")
            (p1 / "cmdline").write_bytes(b"/nix/store/x/bin/elysian-journald\x00--flag\x00")
            (p1 / "maps").write_text(
                "7f0000-7f1000 r-xp 00000000 00:01 123 /nix/store/y/lib/libelymalloc.so\n",
                encoding="utf-8",
            )

            p2 = proc / "202"
            p2.mkdir(parents=True)
            (p2 / "comm").write_text("elysian-kwin\n", encoding="utf-8")
            (p2 / "cmdline").write_bytes(b"/nix/store/x/bin/elysian-kwin\x00")
            (p2 / "maps").write_text(
                "7f0000-7f1000 r-xp 00000000 00:01 456 /nix/store/z/lib/libc.so.6\n",
                encoding="utf-8",
            )

            self.assertEqual(MOD.check_proc_maps(101, proc)["verdict"], "pass")
            self.assertEqual(MOD.check_proc_maps(202, proc)["verdict"], "fail")
            self.assertEqual(MOD.check_proc_maps(0, proc)["verdict"], "fail")

            ok = MOD.check_daemon_inventory(["elysian-journald"], proc)
            self.assertEqual(ok["verdict"], "pass")

            unmapped = MOD.check_daemon_inventory(["elysian-journald", "elysian-kwin"], proc)
            self.assertEqual(unmapped["verdict"], "fail")
            self.assertEqual(unmapped["unmapped"], ["elysian-kwin"])

            missing = MOD.check_daemon_inventory(["elysian-dm"], proc)
            self.assertEqual(missing["verdict"], "fail")
            self.assertEqual(missing["missing"], ["elysian-dm"])

    def test_cli_probe_manifest_and_symlink_safe_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "app.elf"
            good.write_bytes(_build_elf64(b"ElyLD 1.1.1\x00"))
            probe_ok = root / "probe-ok"
            probe_ok.write_text("#!/bin/sh\ntest \"$1\" = \"--require-elymalloc\"\n", encoding="utf-8")
            probe_ok.chmod(probe_ok.stat().st_mode | stat.S_IXUSR)

            manifest = root / "stack-manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schema": "elysian-dogfood-stack/v1",
                        "enableElyld": True,
                        "enableElymalloc": True,
                        "expectedDaemons": [],
                    }
                ),
                encoding="utf-8",
            )

            out_file = root / "report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = MOD.main(
                    [
                        "--binary",
                        str(good),
                        "--manifest",
                        str(manifest),
                        "--probe-bin",
                        str(probe_ok),
                        "--output",
                        str(out_file),
                    ]
                )
            self.assertEqual(rc, 0)
            rep = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(rep["overall"], "pass")

            # Omitting probe-bin reports incomplete under --strict.
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = MOD.main(["--binary", str(good), "--strict", "--format", "markdown"])
            self.assertEqual(rc2, 2)
            self.assertIn("skipped:no-probe-bin", buf2.getvalue())

            # Output symlink must be refused.
            victim = root / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            sym_out = root / "sym.json"
            sym_out.symlink_to(victim)
            with contextlib.redirect_stderr(io.StringIO()):
                rc3 = MOD.main(["--binary", str(good), "--output", str(sym_out)])
            self.assertEqual(rc3, 1)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
