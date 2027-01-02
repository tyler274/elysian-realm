#!/usr/bin/env python3
"""Offline unit tests for scripts/audit-compression-symbols.py (DAB-3671, M67.2)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT_PATH = Path(__file__).with_name("audit-compression-symbols.py")
SPEC = importlib.util.spec_from_file_location("audit_compression_symbols", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _full_fixture() -> dict:
    return {
        "libraries": [
            {
                "soname": name,
                "provided_symbols": list(meta["required_symbols"]),
            }
            for name, meta in MOD.BASELINE_LIBRARIES.items()
        ]
    }


class TestAuditCompressionSymbols(unittest.TestCase):
    def test_full_parity_all_five_libraries(self) -> None:
        report = MOD.evaluate_fixture(_full_fixture())
        self.assertTrue(report["all_parity_ok"])
        self.assertEqual(len(report["libraries"]), 5)
        by_name = {item["soname"]: item for item in report["libraries"]}
        self.assertEqual(by_name["libz.so.1"]["backend"], "zlib-rs")
        self.assertEqual(by_name["libz.so.1"]["stage"], "active")
        self.assertEqual(by_name["libbz2.so.1"]["backend"], "libbzip2-rs")
        self.assertEqual(by_name["libzstd.so.1"]["stage"], "staged")
        self.assertEqual(by_name["liblzma.so.5"]["stage"], "staged")
        self.assertEqual(by_name["libbrotlidec.so.1"]["stage"], "staged")
        for item in report["libraries"]:
            self.assertEqual(item["coverage_pct"], 100.0)
            self.assertEqual(item["missing"], [])

    def test_missing_symbol_and_fail_on_missing_cli(self) -> None:
        fixture = {
            "libraries": [
                {
                    "soname": "libz.so.1",
                    "provided_symbols": ["deflate", "inflate", "extra_helper"],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            fx = Path(tmp) / "fixture.json"
            fx.write_text(json.dumps(fixture), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = MOD.main(["--json-input", str(fx), "--fail-on-missing"])
            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["all_parity_ok"])
            item = payload["libraries"][0]
            self.assertIn("crc32", item["missing"])
            self.assertEqual(item["extra"], ["extra_helper"])

    def test_markdown_and_soname_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = Path(tmp) / "fixture.json"
            fx.write_text(json.dumps(_full_fixture()), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = MOD.main(
                    [
                        "--json-input",
                        str(fx),
                        "--soname",
                        "libbz2.so.1",
                        "--format",
                        "markdown",
                        "--fail-on-missing",
                    ]
                )
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("`libbz2.so.1`", text)
            self.assertNotIn("`libz.so.1`", text)
            self.assertIn("100.00%", text)

    def test_unknown_library_and_bad_fixture_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MOD.evaluate_fixture(
                {"libraries": [{"soname": "libnope.so.1", "provided_symbols": []}]}
            )
        with tempfile.TemporaryDirectory() as tmp:
            fx = Path(tmp) / "bad.json"
            fx.write_text("[]", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = MOD.main(["--json-input", str(fx)])
            self.assertEqual(rc, 2)
            self.assertIn("libraries", err.getvalue())

    def test_atomic_output_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            target = tmp_path / "target.json"
            link = tmp_path / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                MOD.atomic_write_output(link, "{}\n")
            real_out = tmp_path / "report.json"
            MOD.atomic_write_output(real_out, "{\"ok\": true}\n")
            self.assertEqual(json.loads(real_out.read_text(encoding="utf-8")), {"ok": True})

    def test_readelf_parsers(self) -> None:
        dyn = (
            " 0x0000000000000001 (NEEDED)             Shared library: [libz.so.1]\n"
            " 0x0000000000000001 (NEEDED)             Shared library: [libbz2.so.1]\n"
        )
        self.assertEqual(MOD.parse_readelf_dynamic_needed(dyn), ["libbz2.so.1", "libz.so.1"])
        symtab = (
            "   1: 0000000000001234    42 FUNC    GLOBAL DEFAULT   14 deflate@ZLIB_1.2.0\n"
            "   2: 0000000000002000    10 FUNC    LOCAL  DEFAULT   14 internal_helper\n"
            "   3: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND inflate\n"
        )
        self.assertEqual(MOD.parse_readelf_symbols(symtab), ["deflate"])
        self.assertEqual(MOD.parse_readelf_symbols(symtab, include_undefined=True), ["inflate"])


if __name__ == "__main__":
    unittest.main()
