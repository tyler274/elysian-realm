#!/usr/bin/env python3
"""Offline unit tests for scripts/audit-corelibs-symbols.py and elysian-rust-corelibs.nix."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "audit-corelibs-symbols.py"
NIX_PATH = REPO_ROOT / "nix" / "modules" / "elysian-rust-corelibs.nix"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_corelibs_symbols", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class AuditCorelibsSymbolsTests(unittest.TestCase):
    def test_full_and_partial_coverage_fixture(self) -> None:
        fixture = {
            "libraries": [
                {
                    "soname": "libxml2.so.16",
                    "provided": ["xmlReadMemory", "xmlFreeDoc"],
                    "demanded": ["xmlReadMemory", "xmlFreeDoc"],
                    "consumers": ["/bin/app-xml"],
                },
                {
                    "soname": "libexpat.so.1",
                    "provided": ["XML_ParserCreate"],
                    "demanded": ["XML_ParserCreate", "XML_Parse"],
                    "consumers": ["/bin/app-expat"],
                },
                {
                    "soname": "libdbus-1.so.3",
                    "provided": ["dbus_bus_get@LIBDBUS_1_3"],
                    "demanded": ["dbus_bus_get@LIBDBUS_1_3"],
                    "consumers": ["/bin/app-dbus"],
                },
                {
                    "soname": "libblkid.so.1",
                    "provided": ["blkid_get_tag_value"],
                    "demanded": ["blkid_get_tag_value"],
                    "consumers": ["/bin/mount"],
                },
                {
                    "soname": "libuuid.so.1",
                    "provided": ["uuid_generate", "uuid_unparse"],
                    "demanded": ["uuid_generate"],
                    "consumers": ["/bin/app-uuid"],
                },
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "fixture.json"
            fp.write_text(json.dumps(fixture), encoding="utf-8")
            report = MOD.load_json_fixture(fp)

            self.assertEqual(report["schema"], MOD.SCHEMA_VERSION)
            self.assertEqual(report["total_libraries"], 6)
            self.assertEqual(report["total_demanded"], 7)
            self.assertEqual(report["total_covered"], 6)
            self.assertEqual(report["total_missing"], 1)
            self.assertEqual(report["overall_coverage_bps"], 8571)

            by_name = {row["soname"]: row for row in report["libraries"]}
            self.assertEqual(by_name["libxml2.so.16"]["status"], "complete")
            self.assertEqual(by_name["libexpat.so.1"]["status"], "partial")
            self.assertEqual(by_name["libexpat.so.1"]["missing_symbols"], ["XML_Parse"])
            self.assertEqual(by_name["libmount.so.1"]["status"], "pending_live")
            self.assertEqual(by_name["libdbus-1.so.3"]["coverage_bps"], 10000)

            rc = MOD.main(["--json-input", str(fp), "--fail-on-missing"])
            self.assertEqual(rc, 1)

            out_md = Path(td) / "report.md"
            rc_md = MOD.main(
                ["--json-input", str(fp), "--format", "markdown", "--output", str(out_md)]
            )
            self.assertEqual(rc_md, 0)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("`libexpat.so.1`", md_text)
            self.assertIn("pending_live", md_text)
            self.assertNotIn("\u2014", md_text)

    def test_empty_demanded_and_version_stripped_match(self) -> None:
        report = MOD.evaluate_coverage(
            [
                {
                    "soname": "libmount.so.1",
                    "provided": ["mnt_new_context"],
                    "demanded": ["mnt_new_context@MOUNT_2.19"],
                    "consumers": [],
                },
                {
                    "soname": "libuuid.so.1",
                    "provided": [],
                    "demanded": [],
                    "consumers": [],
                },
            ]
        )
        by_name = {row["soname"]: row for row in report["libraries"]}
        self.assertEqual(by_name["libmount.so.1"]["status"], "complete")
        self.assertEqual(by_name["libuuid.so.1"]["coverage_bps"], 10000)
        self.assertEqual(by_name["libuuid.so.1"]["status"], "complete")

    def test_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            MOD.evaluate_coverage([{"soname": "libevil.so.1"}])
        with self.assertRaises(ValueError):
            MOD.evaluate_coverage(
                [
                    {"soname": "libuuid.so.1", "provided": [], "demanded": []},
                    {"soname": "libuuid.so.1", "provided": [], "demanded": []},
                ]
            )
        with self.assertRaises(ValueError):
            MOD.evaluate_coverage(
                [{"soname": "libuuid.so.1", "demanded": ["bad symbol!"]}]
            )
        with self.assertRaises(ValueError):
            MOD.evaluate_coverage(
                [{"soname": "libuuid.so.1", "consumers": ["ok\nctrl"]}]
            )

    def test_readelf_and_nm_parsers(self) -> None:
        re_out = (
            " 0x0000000000000001 (NEEDED)             Shared library: [libxml2.so.16]\n"
            " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
            " 0x0000000000000001 (NEEDED)             Shared library: [libdbus-1.so.3]\n"
        )
        self.assertEqual(
            MOD.parse_readelf_needed(re_out),
            ["libdbus-1.so.3", "libxml2.so.16"],
        )
        nm_out = (
            "                 U xmlReadMemory@LIBXML2_2.6.0\n"
            "                 U dbus_connection_open@LIBDBUS_1_3\n"
            "                 U XML_ParserCreate@EXPAT_2_0\n"
            "                 U blkid_new_probe@BLKID_2.15\n"
            "                 U uuid_parse@UUID_1.0\n"
            "                 U mnt_new_table@MOUNT_2.19\n"
            "                 U printf@GLIBC_2.2.5\n"
        )
        parsed = MOD.parse_nm_undefined(nm_out)
        self.assertEqual(len(parsed), 6)
        self.assertEqual(parsed["libxml2.so.16"], ["xmlReadMemory@LIBXML2_2.6.0"])
        self.assertEqual(parsed["libexpat.so.1"], ["XML_ParserCreate@EXPAT_2_0"])
        self.assertEqual(parsed["libdbus-1.so.3"], ["dbus_connection_open@LIBDBUS_1_3"])
        self.assertEqual(parsed["libblkid.so.1"], ["blkid_new_probe@BLKID_2.15"])
        self.assertEqual(parsed["libuuid.so.1"], ["uuid_parse@UUID_1.0"])
        self.assertEqual(parsed["libmount.so.1"], ["mnt_new_table@MOUNT_2.19"])

    def test_nix_module_safety_invariants(self) -> None:
        text = NIX_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)
        self.assertIn("options.elysian.rustCorelibs", text)
        self.assertIn("lib.mkIf cfg.enable", text)
        for soname in MOD.CORELIBS_TARGETS:
            self.assertIn(soname, text)
        for denied in ("/nix/store", "/tmp", "/var/tmp", "/home", "/root", "/var/lib/sbctl"):
            self.assertIn(denied, text)
        self.assertIn('"zbus"', text)
        self.assertIn('"dbus-broker"', text)


if __name__ == "__main__":
    raise SystemExit(unittest.main())
