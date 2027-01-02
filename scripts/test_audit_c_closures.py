#!/usr/bin/env python3
"""Offline unit tests for scripts/audit-c-closures.py (DAB-3670, M67.1)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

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


if __name__ == "__main__":
    unittest.main()
