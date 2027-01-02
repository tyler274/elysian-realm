#!/usr/bin/env python3
"""Offline unit tests for scripts/audit-c-closures.py (DAB-3670, M67.1)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

SCRIPT_PATH = Path(__file__).with_name("audit-c-closures.py")
SPEC = importlib.util.spec_from_file_location("audit_c_closures", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _sp(tag: str, name: str) -> str:
    h = (tag * 32)[:32]
    return f"/nix/store/{h}-{name}"


def _sample_fixture() -> dict:
    ssl = _sp("a", "openssl-3.3.2")
    zlib = _sp("b", "zlib-1.3.1")
    bz2 = _sp("c", "bzip2-1.0.8")
    fc = _sp("d", "fontconfig-2.15.0")
    dav = _sp("e", "dav1d-1.5.0")
    dbus = _sp("f", "dbus-1.14.10")
    misc = _sp("0", "libfoo-1.0.0")
    data_only = _sp("1", "tzdata-2026a")
    return {
        "system_path": "/run/current-system",
        "entries": [
            {
                "store_path": ssl,
                "nar_size": 8_000_000,
                "referrers": [zlib, bz2, fc, dav, ssl],
                "sonames": ["libssl.so.3", "libcrypto.so.3"],
            },
            {
                "store_path": zlib,
                "nar_size": 500_000,
                "referrer_count": 120,
                "sonames": ["libz.so.1"],
            },
            {
                "store_path": bz2,
                "nar_size": 250_000,
                "referrer_count": 15,
                "sonames": ["libbz2.so.1"],
            },
            {
                "store_path": fc,
                "nar_size": 1_200_000,
                "referrer_count": 8,
                "sonames": ["libfontconfig.so.1"],
            },
            {
                "store_path": dav,
                "nar_size": 1_900_000,
                "referrer_count": 2,
                "sonames": ["libdav1d.so.7"],
            },
            {
                "store_path": dbus,
                "nar_size": 900_000,
                "referrer_count": 20,
                "sonames": ["libdbus-1.so.3"],
            },
            {
                "store_path": misc,
                "nar_size": 3_000_000,
                "referrer_count": 1,
                "sonames": ["libfoo.so.1"],
            },
            {
                "store_path": data_only,
                "nar_size": 400_000,
                "referrer_count": 3,
                "sonames": [],
            },
        ],
    }


def _build_strtab(strings: list[str]) -> tuple[bytes, dict[str, int]]:
    buf = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for s in strings:
        if s not in offsets:
            offsets[s] = len(buf)
            buf.extend(s.encode("utf-8") + b"\x00")
    return bytes(buf), offsets


def _make_elf64_shdr_sample(
    *,
    endian: str = "<",
    soname: str | None = "libz.so.1",
    needed: list[str] | None = None,
    undef_globals: list[str] | None = None,
    undef_weaks: list[str] | None = None,
    defined_exports: list[str] | None = None,
    e_machine: int = 62,
) -> bytes:
    """Build a valid minimal ELF64 shared object with SHT_DYNAMIC + SHT_DYNSYM."""
    needed = needed or []
    undef_globals = undef_globals or []
    undef_weaks = undef_weaks or []
    defined_exports = defined_exports or []

    all_strs: list[str] = list(needed) + list(undef_globals) + list(undef_weaks) + list(defined_exports)
    if soname is not None:
        all_strs.append(soname)
    dynstr, offs = _build_strtab(all_strs)

    dyn_entries = bytearray()
    for dep in needed:
        dyn_entries.extend(struct.pack(f"{endian}qQ", 1, offs[dep]))  # DT_NEEDED
    if soname is not None:
        dyn_entries.extend(struct.pack(f"{endian}qQ", 14, offs[soname]))  # DT_SONAME
    dyn_entries.extend(struct.pack(f"{endian}qQ", 0, 0))  # DT_NULL

    syms = bytearray(struct.pack(f"{endian}IBBHQQ", 0, 0, 0, 0, 0, 0))  # STN_UNDEF
    for name in undef_globals:
        syms.extend(struct.pack(f"{endian}IBBHQQ", offs[name], (1 << 4) | 2, 0, 0, 0, 0))
    for name in undef_weaks:
        syms.extend(struct.pack(f"{endian}IBBHQQ", offs[name], (2 << 4) | 2, 0, 0, 0, 0))
    for name in defined_exports:
        syms.extend(struct.pack(f"{endian}IBBHQQ", offs[name], (1 << 4) | 2, 0, 1, 0x1000, 16))

    ehsize = 64
    shentsize = 64
    dynstr_off = ehsize
    dynamic_off = dynstr_off + len(dynstr)
    dynsym_off = dynamic_off + len(dyn_entries)
    shoff = dynsym_off + len(syms)

    ei_data = 1 if endian == "<" else 2
    e_ident = b"\x7fELF" + bytes([2, ei_data, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        3,          # ET_DYN
        e_machine,  # EM_X86_64
        1,          # EV_CURRENT
        0,          # e_entry
        0,          # e_phoff
        shoff,      # e_shoff
        0,          # e_flags
        ehsize,
        0,          # e_phentsize
        0,          # e_phnum
        shentsize,
        4,          # e_shnum: NULL, .dynstr, .dynamic, .dynsym
        0,          # e_shstrndx
    )

    sh_null = struct.pack(f"{endian}IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_dynstr = struct.pack(f"{endian}IIQQQQIIQQ", 0, 3, 2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh_dynamic = struct.pack(f"{endian}IIQQQQIIQQ", 0, 6, 3, 0, dynamic_off, len(dyn_entries), 1, 0, 8, 16)
    sh_dynsym = struct.pack(f"{endian}IIQQQQIIQQ", 0, 11, 2, 0, dynsym_off, len(syms), 1, 1, 8, 24)
    return ehdr + dynstr + bytes(dyn_entries) + bytes(syms) + sh_null + sh_dynstr + sh_dynamic + sh_dynsym


def _make_elf64_sectionless_pt_dynamic(
    *,
    soname: str,
    needed: list[str],
) -> bytes:
    """Build a stripped ELF64 with PT_LOAD + PT_DYNAMIC and zero section headers."""
    dynstr, offs = _build_strtab(needed + [soname])
    str_vaddr = 0x2000
    dyn_entries = bytearray()
    dyn_entries.extend(struct.pack("<qQ", 5, str_vaddr))  # DT_STRTAB
    dyn_entries.extend(struct.pack("<qQ", 10, len(dynstr)))  # DT_STRSZ
    for dep in needed:
        dyn_entries.extend(struct.pack("<qQ", 1, offs[dep]))  # DT_NEEDED
    dyn_entries.extend(struct.pack("<qQ", 14, offs[soname]))  # DT_SONAME
    dyn_entries.extend(struct.pack("<qQ", 0, 0))  # DT_NULL

    ehsize = 64
    phentsize = 56
    phoff = ehsize
    dynstr_off = phoff + 2 * phentsize
    dynamic_off = dynstr_off + len(dynstr)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3, 62, 1, 0, phoff, 0, 0, ehsize, phentsize, 2, 0, 0, 0
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, 4, dynstr_off, str_vaddr, str_vaddr, len(dynstr), len(dynstr), 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dynamic_off, 0x3000, 0x3000, len(dyn_entries), len(dyn_entries), 8)
    return ehdr + ph_load + ph_dyn + dynstr + bytes(dyn_entries)


class AuditCClosuresTests(unittest.TestCase):
    def test_json_mode_sorting_totals_and_self_ref_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = Path(td) / "fixture.json"
            fx.write_text(json.dumps(_sample_fixture()), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = MOD.main(["--json-input", str(fx), "--format", "json", "--top", "4"])
            self.assertEqual(rc, 0)
            rep = json.loads(out.getvalue())
            self.assertEqual(rep["schema"], "elysian-c-closure-census/v1")
            self.assertEqual(rep["totals"]["store_paths"], 8)
            self.assertEqual(rep["totals"]["so_packages"], 7)
            self.assertEqual(rep["totals"]["strategies"]["adopt-and-extend"], 6)
            self.assertEqual(rep["totals"]["strategies"]["unmapped"], 1)
            pkgs = [r["package"] for r in rep["packages"]]
            self.assertEqual(
                pkgs,
                ["zlib-1.3.1", "dbus-1.14.10", "bzip2-1.0.8", "fontconfig-2.15.0"],
            )

            # Verify openssl self-ref is excluded (4 distinct external referrers, not 5)
            out_all = io.StringIO()
            with redirect_stdout(out_all):
                rc2 = MOD.main(
                    ["--json-input", str(fx), "--format", "json", "--sort", "nar-size", "--top", "2"]
                )
            self.assertEqual(rc2, 0)
            rep2 = json.loads(out_all.getvalue())
            self.assertEqual(rep2["packages"][0]["package"], "openssl-3.3.2")
            self.assertEqual(rep2["packages"][0]["referrer_count"], 4)
            self.assertIn("rustls-openssl-compat", rep2["packages"][0]["target"])

    def test_markdown_and_atomic_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = Path(td) / "fixture.json"
            out_md = Path(td) / "report.md"
            fx.write_text(json.dumps(_sample_fixture()), encoding="utf-8")
            rc = MOD.main(
                ["--json-input", str(fx), "--format", "markdown", "--top", "3", "--output", str(out_md)]
            )
            self.assertEqual(rc, 0)
            text = out_md.read_text(encoding="utf-8")
            self.assertIn("# C-Library Closure Census", text)
            self.assertIn("zlib-rs", text)
            self.assertIn("zbus", text)
            self.assertIn("libbzip2-rs", text)

    def test_classify_all_core_families(self) -> None:
        self.assertEqual(MOD.classify_sonames(["libssl.so.3"])["milestone"], "M67.3 (DAB-3672)")
        self.assertEqual(MOD.classify_sonames(["libz.so.1"])["strategy"], "adopt-and-extend")
        self.assertEqual(MOD.classify_sonames(["libbz2.so.1"])["target"], "Trifecta Tech Foundation libbzip2-rs")
        self.assertEqual(MOD.classify_sonames(["libharfbuzz.so.0"])["target"], "harfrust")
        self.assertEqual(MOD.classify_sonames(["libharfbuzz.so.0"])["milestone"], "M67.5 (DAB-3674)")
        self.assertEqual(MOD.classify_sonames(["libdbus-1.so.3"])["milestone"], "M67.4 (DAB-3673)")
        self.assertEqual(MOD.classify_sonames(["libxml2.so.2"])["milestone"], "M67.4 (DAB-3673)")
        self.assertEqual(MOD.classify_sonames(["libblkid.so.1"])["milestone"], "M67.4 (DAB-3673)")
        self.assertEqual(MOD.classify_sonames(["libxkbcommon.so.0"])["milestone"], "M67.5 (DAB-3674)")
        self.assertEqual(MOD.classify_sonames(["libwayland-client.so.0"])["strategy"], "in-tree-build")
        self.assertEqual(MOD.classify_sonames(["libsystemd.so.0"])["strategy"], "in-tree-build")
        self.assertEqual(MOD.classify_sonames(["libunknown.so.9"])["strategy"], "unmapped")

    def test_rejects_bad_inputs_and_traversal(self) -> None:
        bad_cases = [
            {"entries": [{"store_path": "/etc/passwd", "nar_size": 1, "sonames": ["a.so"]}]},
            {"entries": [{"store_path": _sp("a", "ok"), "nar_size": -5, "sonames": ["a.so"]}]},
            {"entries": [{"store_path": _sp("a", "ok"), "nar_size": True, "sonames": ["a.so"]}]},
            {"entries": [{"store_path": _sp("a", "ok"), "nar_size": 1, "sonames": ["a.so"]},
                         {"store_path": _sp("a", "ok"), "nar_size": 2, "sonames": ["b.so"]}]},
            {"entries": [{"store_path": _sp("a", "ok"), "nar_size": 1, "referrer_count": False, "sonames": ["a.so"]}]},
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, bad in enumerate(bad_cases):
                p = Path(td) / f"bad-{idx}.json"
                p.write_text(json.dumps(bad), encoding="utf-8")
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = MOD.main(["--json-input", str(p)])
                self.assertEqual(rc, 2, f"expected rc=2 for case {idx}")

            err_top = io.StringIO()
            fx = Path(td) / "ok.json"
            fx.write_text(json.dumps(_sample_fixture()), encoding="utf-8")
            with redirect_stderr(err_top):
                rc = MOD.main(["--json-input", str(fx), "--top", "0"])
            self.assertEqual(rc, 2)

            err_trav = io.StringIO()
            with redirect_stderr(err_trav):
                rc = MOD.main(["--system-path", "/run/../etc"])
            self.assertEqual(rc, 2)

    def test_symlink_output_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = Path(td) / "ok.json"
            target = Path(td) / "target.md"
            link = Path(td) / "link.md"
            fx.write_text(json.dumps(_sample_fixture()), encoding="utf-8")
            target.write_text("keep", encoding="utf-8")
            link.symlink_to(target)
            err = io.StringIO()
            with redirect_stderr(err):
                rc = MOD.main(["--json-input", str(fx), "--output", str(link)])
            self.assertEqual(rc, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_no_shell_true_or_dangerous_exec(self) -> None:
        src = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("shell=False", src)
        self.assertNotIn("shell=True", src)
        self.assertNotIn("os.system(", src)
        self.assertNotIn("eval(", src)
        self.assertNotIn("pickle.", src)

    def test_elf64_little_and_big_endian_deps_and_undef_symbols(self) -> None:
        raw_le = _make_elf64_shdr_sample(
            endian="<",
            soname="libpng16.so.16",
            needed=["libz.so.1", "libm.so.6", "libz.so.1", "libc.so.6"],
            undef_globals=["inflate", "memcpy", "pow"],
            undef_weaks=["__gmon_start__"],
            defined_exports=["png_create_read_struct"],
        )
        rep_le = MOD.parse_elf64_deps_and_undef_symbols(raw_le, source="libpng16.so.16")
        self.assertEqual(rep_le["elf_class"], 64)
        self.assertEqual(rep_le["endian"], "little")
        self.assertEqual(rep_le["soname"], "libpng16.so.16")
        self.assertEqual(rep_le["dt_needed"], ["libz.so.1", "libm.so.6", "libc.so.6"])
        self.assertEqual(rep_le["dt_needed_count"], 3)
        self.assertEqual(
            rep_le["undefined_symbols"],
            ["__gmon_start__", "inflate", "memcpy", "pow"],
        )
        self.assertEqual(rep_le["undefined_symbol_count"], 4)
        self.assertEqual(rep_le["weak_undefined_symbol_count"], 1)
        self.assertEqual(rep_le["target_matches"], ["libpng16.so.16"])
        self.assertEqual(rep_le["classification"]["milestone"], "M67.5 (DAB-3674)")

        raw_be = _make_elf64_shdr_sample(
            endian=">",
            soname="libbz2.so.1",
            needed=["libc.so.6"],
            undef_globals=["fopen", "malloc"],
            defined_exports=["BZ2_bzCompress"],
            e_machine=21,
        )
        rep_be = MOD.parse_elf64_deps_and_undef_symbols(raw_be, source="libbz2.so.1")
        self.assertEqual(rep_be["endian"], "big")
        self.assertEqual(rep_be["e_machine"], 21)
        self.assertEqual(rep_be["soname"], "libbz2.so.1")
        self.assertEqual(rep_be["dt_needed"], ["libc.so.6"])
        self.assertEqual(rep_be["undefined_symbols"], ["fopen", "malloc"])
        self.assertEqual(rep_be["weak_undefined_symbol_count"], 0)
        self.assertEqual(rep_be["target_matches"], ["libbz2.so.1"])

    def test_elf64_sectionless_pt_dynamic_fallback(self) -> None:
        raw = _make_elf64_sectionless_pt_dynamic(
            soname="libwayland-client.so.0",
            needed=["libffi.so.8", "libc.so.6"],
        )
        rep = MOD.parse_elf64_deps_and_undef_symbols(raw, source="libwayland-client.so.0")
        self.assertEqual(rep["soname"], "libwayland-client.so.0")
        self.assertEqual(rep["dt_needed"], ["libffi.so.8", "libc.so.6"])
        self.assertEqual(rep["undefined_symbol_count"], 0)
        self.assertEqual(rep["target_matches"], ["libwayland-client.so.0"])

    def test_cli_elf_and_closure_symbols_zero_subprocesses(self) -> None:
        expected_targets = (
            "libz.so.1",
            "libbz2.so.1",
            "libzstd.so.1",
            "liblzma.so.5",
            "libwayland-client.so.0",
            "libwayland-server.so.0",
            "libxkbcommon.so.0",
            "libpng16.so.16",
            "libjpeg.so.62",
            "libfreetype.so.6",
            "libharfbuzz.so.0",
        )
        self.assertEqual(MOD.M67_CLOSURE_SYMBOL_TARGETS, expected_targets)

        with tempfile.TemporaryDirectory() as td:
            zlib_so = Path(td) / "libz.so.1"
            ft_so = Path(td) / "libfreetype.so.6"
            zlib_so.write_bytes(
                _make_elf64_shdr_sample(
                    soname="libz.so.1",
                    needed=["libc.so.6"],
                    undef_globals=["malloc", "free"],
                )
            )
            ft_so.write_bytes(
                _make_elf64_shdr_sample(
                    soname="libfreetype.so.6",
                    needed=["libz.so.1", "libbz2.so.1", "libpng16.so.16", "libc.so.6"],
                    undef_globals=["inflate", "malloc", "BZ2_bzDecompress"],
                )
            )

            with mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("subprocess.run must not be called for --elf"),
            ):
                out_json = io.StringIO()
                with redirect_stdout(out_json):
                    rc = MOD.main(
                        [
                            "--elf",
                            str(zlib_so),
                            "--elf",
                            str(ft_so),
                            "--closure-symbols",
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc, 0)
                rep = json.loads(out_json.getvalue())
                self.assertEqual(rep["schema"], "elysian-c-closure-symbols/v1")
                self.assertEqual(rep["totals"]["elf_files_scanned"], 2)
                self.assertEqual(rep["totals"]["target_libraries_total"], 11)
                self.assertEqual(rep["totals"]["target_libraries_measured"], 2)
                self.assertEqual(rep["totals"]["target_libraries_pending_live"], 9)
                self.assertEqual(rep["totals"]["total_dt_needed_edges"], 5)
                self.assertEqual(rep["totals"]["unique_dt_needed"], 4)
                self.assertEqual(rep["totals"]["total_undefined_symbols"], 5)
                self.assertEqual(rep["totals"]["unique_undefined_symbols"], 4)

                by_name = {r["soname"]: r for r in rep["target_libraries"]}
                self.assertEqual(by_name["libz.so.1"]["status"], "measured")
                self.assertEqual(by_name["libz.so.1"]["referenced_by_count"], 1)
                self.assertEqual(by_name["libfreetype.so.6"]["status"], "measured")
                self.assertEqual(by_name["libfreetype.so.6"]["undefined_symbol_count"], 3)
                self.assertEqual(by_name["libharfbuzz.so.0"]["status"], "PendingLive")
                self.assertIsNone(by_name["libharfbuzz.so.0"]["dt_needed_count"])
                self.assertIsNone(by_name["libharfbuzz.so.0"]["undefined_symbol_count"])
                self.assertEqual(by_name["libbz2.so.1"]["referenced_by_count"], 1)

                out_md = io.StringIO()
                with redirect_stdout(out_md):
                    rc_md = MOD.main(["--elf", str(zlib_so), "--format", "markdown"])
                self.assertEqual(rc_md, 0)
                md = out_md.getvalue()
                self.assertIn("# C-Library Closure Symbol Census", md)
                self.assertIn("`libz.so.1`", md)
                self.assertIn("PendingLive", md)

                out_standalone = io.StringIO()
                with redirect_stdout(out_standalone):
                    rc_st = MOD.main(["--closure-symbols", "--format", "json"])
                self.assertEqual(rc_st, 0)
                rep_st = json.loads(out_standalone.getvalue())
                self.assertEqual(rep_st["totals"]["elf_files_scanned"], 0)
                self.assertEqual(rep_st["totals"]["target_libraries_pending_live"], 11)

    def test_json_input_with_closure_symbols_preserves_census_and_marks_pending_live(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = Path(td) / "fixture.json"
            fx.write_text(json.dumps(_sample_fixture()), encoding="utf-8")
            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc = MOD.main(
                    ["--json-input", str(fx), "--closure-symbols", "--format", "json"]
                )
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.getvalue())
            self.assertEqual(rep["schema"], "elysian-c-closure-census/v1")
            sym = rep["closure_symbols"]
            self.assertEqual(sym["schema"], "elysian-c-closure-symbols/v1")
            by_name = {r["soname"]: r for r in sym["target_libraries"]}
            self.assertTrue(by_name["libz.so.1"]["present"])
            self.assertEqual(by_name["libz.so.1"]["status"], "PendingLive")
            self.assertIsNone(by_name["libz.so.1"]["undefined_symbol_count"])
            self.assertFalse(by_name["libharfbuzz.so.0"]["present"])

            out_md = io.StringIO()
            with redirect_stdout(out_md):
                rc_md = MOD.main(
                    ["--json-input", str(fx), "--closure-symbols", "--format", "markdown"]
                )
            self.assertEqual(rc_md, 0)
            self.assertIn("# C-Library Closure Census", out_md.getvalue())
            self.assertIn("# C-Library Closure Symbol Census", out_md.getvalue())

    def test_elf64_rejects_malformed_and_store_scan_skips_symlinks_and_scripts(self) -> None:
        bad_blobs = [
            b"",
            b"not-an-elf-file",
            b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 56,  # ELF32
            b"\x7fELF" + bytes([2, 9, 1, 0]) + b"\x00" * 56,  # bad endian
            b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, 500, 0, 64, 0, 0, 64, 2, 0),
        ]
        for idx, blob in enumerate(bad_blobs):
            with self.assertRaises(ValueError, msg=f"bad blob {idx} should fail"):
                MOD.parse_elf64_deps_and_undef_symbols(blob, source=f"bad-{idx}.so")

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(MOD.main([]), 2)
        with redirect_stderr(err):
            self.assertEqual(MOD.main(["--elf", "/tmp/../etc/passwd"]), 2)

        with tempfile.TemporaryDirectory() as td:
            lib = Path(td) / "lib"
            lib.mkdir()
            real_so = lib / "libzstd.so.1"
            real_so.write_bytes(
                _make_elf64_shdr_sample(soname="libzstd.so.1", needed=["libc.so.6"], undef_globals=["free"])
            )
            (lib / "libzstd.so").symlink_to(real_so)
            (lib / "libc.so").write_text("GROUP ( /lib/libc.so.6 )\n", encoding="utf-8")
            scanned = MOD._scan_store_path_elf_reports(td)
            self.assertEqual(len(scanned), 1)
            self.assertEqual(scanned[0]["soname"], "libzstd.so.1")


if __name__ == "__main__":
    unittest.main()
