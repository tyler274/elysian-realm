#!/usr/bin/env python3
"""Offline unit tests for scripts/run-upstream-cabi-conformance.py (DAB-3675)."""

from __future__ import annotations

import importlib.util
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "run-upstream-cabi-conformance.py"
REPO_ROOT = SCRIPT_PATH.parent.parent
RATCHET_PATH = REPO_ROOT / "formal" / "cabi-conformance-ratchet.json"

SPEC = importlib.util.spec_from_file_location("run_upstream_cabi_conformance", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def _make_elf64_with_comment(comment: bytes) -> bytes:
    """Construct a minimal synthetic ELF64 binary containing a .comment section."""
    shstrtab = b"\x00.shstrtab\x00.comment\x00"
    comment_data = comment + b"\x00"
    header_size = 64
    shstrtab_off = header_size
    comment_off = shstrtab_off + len(shstrtab)
    shoff = comment_off + len(comment_data)

    ehdr = bytearray(header_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)

    sh_null = bytes(64)
    sh_str = bytearray(64)
    struct.pack_into("<I", sh_str, 0, 1)
    struct.pack_into("<QQ", sh_str, 24, shstrtab_off, len(shstrtab))

    sh_cmt = bytearray(64)
    struct.pack_into("<I", sh_cmt, 0, 11)
    struct.pack_into("<QQ", sh_cmt, 24, comment_off, len(comment_data))

    return bytes(ehdr) + shstrtab + comment_data + sh_null + bytes(sh_str) + bytes(sh_cmt)


def _good_provenance() -> dict[str, object]:
    return {
        "elyld": {"linker": "ElyLD 0.1.0-alpha.1"},
        "elymalloc": {"allocator_active": True, "mapped_lib": "/lib/libelymalloc.so"},
    }


class TestUpstreamCabiConformance(unittest.TestCase):
    def test_repo_ratchet_is_valid_and_pending_live(self) -> None:
        doc = json.loads(RATCHET_PATH.read_text(encoding="utf-8"))
        self.assertEqual(MOD.validate_ratchet(doc), [])
        self.assertTrue(doc["require_elyld_provenance"])
        self.assertTrue(doc["require_elymalloc_provenance"])
        self.assertEqual(len(doc["suites"]), 22)
        for suite_id, entry in doc["suites"].items():
            self.assertEqual(entry["status"], "PendingLive", suite_id)
            self.assertEqual(entry["min_passed"], 0, suite_id)
            self.assertEqual(entry["min_pass_rate_pct"], 0.0, suite_id)

    def test_dry_run_json_and_markdown(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = MOD.main(["--dry-run", "--ratchet", str(RATCHET_PATH), "--format", "json"])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["verdict"], "DRY_RUN_OK")
        self.assertEqual(report["totals"]["selected"], 25)
        self.assertEqual(report["totals"]["in_tree"], 3)
        self.assertEqual(report["totals"]["executed"], 0)
        self.assertEqual(report["totals"]["pending_live"], 25)

        md_buf = io.StringIO()
        with redirect_stdout(md_buf):
            rc = MOD.main(
                [
                    "--dry-run",
                    "--ratchet",
                    str(RATCHET_PATH),
                    "--group",
                    "openssl3",
                    "--format",
                    "markdown",
                ]
            )
        self.assertEqual(rc, 0)
        text = md_buf.getvalue()
        self.assertIn("evp_test", text)
        self.assertIn("sslapitest", text)
        self.assertIn("elysian-openssl-abi", text)
        self.assertIn("In-Tree C-ABI Targets", text)
        self.assertIn("534 symbols", text)
        self.assertNotIn("zlib", text)

    def test_offline_fixture_passes_with_valid_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fix = Path(tmp) / "fixture.json"
            fix.write_text(
                json.dumps(
                    {
                        "results": {
                            "evp_test": {
                                "status": "executed",
                                "passed": 120,
                                "failed": 0,
                                "provenance": _good_provenance(),
                            },
                            "zlib": {
                                "status": "executed",
                                "passed": 15,
                                "failed": 0,
                                "provenance": _good_provenance(),
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = MOD.main(
                    [
                        "--offline-fixture",
                        str(fix),
                        "--ratchet",
                        str(RATCHET_PATH),
                        "--suite",
                        "evp_test",
                        "--suite",
                        "zlib",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["totals"]["executed"], 2)
            self.assertEqual(report["totals"]["failed"], 0)

    def test_missing_or_fallback_provenance_fails_closed(self) -> None:
        ratchet = json.loads(RATCHET_PATH.read_text(encoding="utf-8"))
        bad_cases = [
            None,
            {"elyld": {"linker": "GNU ld (GNU Binutils) 2.42"}, "elymalloc": _good_provenance()["elymalloc"]},
            {"elyld": {"linker": "Ubuntu LLD 18.1"}, "elymalloc": _good_provenance()["elymalloc"]},
            {"elyld": {"linker": "ElyLD 0.1"}, "elymalloc": {"allocator_active": False, "mapped_lib": "libelymalloc.so"}},
            {"elyld": {"linker": "ElyLD 0.1"}, "elymalloc": {"allocator_active": True, "mapped_lib": "libc.so.6"}},
        ]
        for prov in bad_cases:
            report = MOD.evaluate_fixture(
                ratchet,
                {
                    "results": {
                        "evp_test": {
                            "status": "executed",
                            "passed": 10,
                            "failed": 0,
                            "provenance": prov,
                        }
                    }
                },
                [MOD.SUITE_BY_ID["evp_test"]],
                require_live=True,
            )
            self.assertEqual(report["verdict"], "FAIL", f"expected FAIL for {prov!r}")
            self.assertFalse(report["suites"][0]["provenance_ok"])

    def test_ratchet_regression_and_require_live_fail_closed(self) -> None:
        ratchet = json.loads(RATCHET_PATH.read_text(encoding="utf-8"))
        ratchet["suites"]["zlib"]["status"] = "executed"
        ratchet["suites"]["zlib"]["min_passed"] = 20
        ratchet["suites"]["zlib"]["min_pass_rate_pct"] = 95.0
        ratchet["suites"]["zlib"]["max_failed"] = 1

        regressed = MOD.evaluate_fixture(
            ratchet,
            {
                "results": {
                    "zlib": {
                        "status": "executed",
                        "passed": 18,
                        "failed": 2,
                        "provenance": _good_provenance(),
                    }
                }
            },
            [MOD.SUITE_BY_ID["zlib"]],
            require_live=False,
        )
        self.assertEqual(regressed["verdict"], "FAIL")
        joined = " ".join(regressed["suites"][0]["errors"])
        self.assertIn("min_passed", joined)
        self.assertIn("min_pass_rate_pct", joined)
        self.assertIn("max_failed", joined)

        pending = MOD.evaluate_fixture(
            json.loads(RATCHET_PATH.read_text(encoding="utf-8")),
            {"results": {}},
            [MOD.SUITE_BY_ID["pw-test"]],
            require_live=True,
        )
        self.assertEqual(pending["verdict"], "FAIL")

    def test_elf64_comment_parser_and_atomic_output_safety(self) -> None:
        good_elf = _make_elf64_with_comment(b"ElyLD 0.1.0-alpha.1")
        comments = MOD.parse_elf64_comment(good_elf)
        self.assertEqual(comments, ["ElyLD 0.1.0-alpha.1"])
        self.assertEqual(MOD.verify_elyld_linker_text(" | ".join(comments)), (True, "ok"))

        bad_elf = _make_elf64_with_comment(b"GNU ld (GNU Binutils) 2.41")
        bad_comments = MOD.parse_elf64_comment(bad_elf)
        ok, _ = MOD.verify_elyld_linker_text(" | ".join(bad_comments))
        self.assertFalse(ok)

        with self.assertRaises(ValueError):
            MOD.parse_elf64_comment(b"not-elf")

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.md"
            rc = MOD.main(
                [
                    "--dry-run",
                    "--ratchet",
                    str(RATCHET_PATH),
                    "--output",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.exists())

            sym_path = Path(tmp) / "link.md"
            sym_path.symlink_to(out_path)
            rc_sym = MOD.main(
                [
                    "--dry-run",
                    "--ratchet",
                    str(RATCHET_PATH),
                    "--output",
                    str(sym_path),
                ]
            )
            self.assertEqual(rc_sym, 2)

    def test_in_tree_suites_registered_and_filterable(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = MOD.main(
                [
                    "--dry-run",
                    "--ratchet",
                    str(RATCHET_PATH),
                    "--suite",
                    "elysian-openssl-abi",
                    "--suite",
                    "elysian-libpipewire-abi",
                    "--suite",
                    "elysian-libsystemd-abi",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["totals"]["selected"], 3)
        self.assertEqual(report["totals"]["in_tree"], 3)
        by_id = {row["suite_id"]: row for row in report["suites"]}

        openssl_row = by_id["elysian-openssl-abi"]
        self.assertEqual(openssl_row["group"], "openssl3")
        self.assertEqual(openssl_row["ticket"], "DAB-3672")
        self.assertEqual(openssl_row["expected_sonames"], ["libssl.so.3", "libcrypto.so.3"])
        self.assertIn("OPENSSL_3.0.0..3.5.0", openssl_row["census_ref"])
        self.assertIn("534 symbols", openssl_row["census_ref"])
        self.assertEqual(openssl_row["floor_status"], "PendingLive")

        pw_row = by_id["elysian-libpipewire-abi"]
        self.assertEqual(pw_row["group"], "pipewire")
        self.assertEqual(pw_row["ticket"], "DAB-3660")
        self.assertEqual(pw_row["expected_sonames"], ["libpipewire-0.3.so.0"])
        self.assertEqual(
            pw_row["version_script"],
            "crates/audio/elysian-libpipewire-abi/libpipewire-0.3.map",
        )
        self.assertEqual(pw_row["version_script_exports"], 45)

        sd_row = by_id["elysian-libsystemd-abi"]
        self.assertEqual(sd_row["group"], "systemd")
        self.assertEqual(sd_row["ticket"], "DAB-3662")
        self.assertEqual(sd_row["expected_sonames"], ["libsystemd.so.0"])
        self.assertEqual(
            sd_row["version_script"],
            "crates/os/elysian-libsystemd-abi/libsystemd.map",
        )
        self.assertEqual(sd_row["version_script_exports"], 110)

        for group, expected_id in (
            ("openssl3", "elysian-openssl-abi"),
            ("pipewire", "elysian-libpipewire-abi"),
            ("systemd", "elysian-libsystemd-abi"),
        ):
            ids = [s.suite_id for s in MOD.select_suites(group, None)]
            self.assertIn(expected_id, ids)

    def test_version_script_parser_and_rejection_paths(self) -> None:
        pw_map = REPO_ROOT / "crates/audio/elysian-libpipewire-abi/libpipewire-0.3.map"
        pw_syms = MOD.parse_version_script_exports(pw_map)
        self.assertEqual(len(pw_syms), 45)
        self.assertIn("pw_get_library_version", pw_syms)
        self.assertIn("pw_init", pw_syms)
        self.assertIn("pw_proxy_destroy", pw_syms)

        sd_map = REPO_ROOT / "crates/os/elysian-libsystemd-abi/libsystemd.map"
        sd_syms = MOD.parse_version_script_exports(sd_map)
        self.assertEqual(len(sd_syms), 110)
        self.assertIn("sd_notify", sd_syms)
        self.assertIn("sd_bus_open", sd_syms)
        self.assertIn("sd_session_get_leader", sd_syms)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            commented = tmp_path / "commented.map"
            commented.write_text(
                "/* block comment */\n"
                "V1 {\n"
                "  global:\n"
                "    alpha; // line comment\n"
                "    beta;\n"
                "  local:\n"
                "    *;\n"
                "};\n"
                "V2 {\n"
                "  global:\n"
                "    gamma;\n"
                "} V1;\n",
                encoding="utf-8",
            )
            self.assertEqual(MOD.parse_version_script_exports(commented), ["alpha", "beta", "gamma"])

            dup = tmp_path / "dup.map"
            dup.write_text("V1 { global: alpha; alpha; local: *; };\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(dup)

            bad_sym = tmp_path / "bad_sym.map"
            bad_sym.write_text("V1 { global: 123bad; local: *; };\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(bad_sym)

            unclosed = tmp_path / "unclosed.map"
            unclosed.write_text("V1 { global: alpha;\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(unclosed)

            sym = tmp_path / "link.map"
            sym.symlink_to(commented)
            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(sym)

            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(tmp_path / "missing.map")

            with self.assertRaises(ValueError):
                MOD.parse_version_script_exports(tmp_path / ".." / "escape.map")

            spec = MOD.SuiteSpec(
                "syn-map",
                "pipewire",
                "DAB-3660",
                "synthetic",
                ("true",),
                version_script="link.map",
                in_tree=True,
            )
            with self.assertRaises(ValueError):
                MOD._inspect_version_script_count(spec, repo_root=tmp_path)

    def test_in_tree_offline_fixture_and_live_pending_behavior(self) -> None:
        ratchet = json.loads(RATCHET_PATH.read_text(encoding="utf-8"))
        in_tree_specs = list(MOD.IN_TREE_CABI_SUITES)

        pending = MOD.evaluate_fixture(ratchet, {"results": {}}, in_tree_specs, require_live=False)
        self.assertEqual(pending["verdict"], "PASS")
        self.assertEqual(pending["totals"]["pending_live"], 3)
        self.assertEqual(pending["totals"]["executed"], 0)

        strict_pending = MOD.evaluate_fixture(ratchet, {"results": {}}, in_tree_specs, require_live=True)
        self.assertEqual(strict_pending["verdict"], "FAIL")
        self.assertEqual(strict_pending["totals"]["failed"], 3)

        live_report = MOD.run_live_probes(ratchet, in_tree_specs, timeout_s=5, require_live=False)
        self.assertEqual(live_report["mode"], "live")
        self.assertEqual(live_report["verdict"], "PASS")
        self.assertEqual(live_report["totals"]["pending_live"], 3)
        self.assertEqual(live_report["totals"]["executed"], 0)

        live_strict = MOD.run_live_probes(ratchet, in_tree_specs, timeout_s=5, require_live=True)
        self.assertEqual(live_strict["verdict"], "FAIL")
        self.assertEqual(live_strict["totals"]["failed"], 3)

        passed = MOD.evaluate_fixture(
            ratchet,
            {
                "results": {
                    "elysian-openssl-abi": {
                        "status": "executed",
                        "passed": 12,
                        "failed": 0,
                        "provenance": _good_provenance(),
                    },
                    "elysian-libpipewire-abi": {
                        "status": "executed",
                        "passed": 8,
                        "failed": 0,
                        "provenance": _good_provenance(),
                    },
                    "elysian-libsystemd-abi": {
                        "status": "executed",
                        "passed": 10,
                        "failed": 0,
                        "provenance": _good_provenance(),
                    },
                }
            },
            in_tree_specs,
            require_live=True,
        )
        self.assertEqual(passed["verdict"], "PASS")
        self.assertEqual(passed["totals"]["executed"], 3)
        self.assertEqual(passed["totals"]["failed"], 0)

        bad_prov = MOD.evaluate_fixture(
            ratchet,
            {
                "results": {
                    "elysian-openssl-abi": {
                        "status": "executed",
                        "passed": 12,
                        "failed": 0,
                        "provenance": {"elyld": {"linker": "GNU ld 2.42"}, "elymalloc": _good_provenance()["elymalloc"]},
                    }
                }
            },
            [MOD.SUITE_BY_ID["elysian-openssl-abi"]],
            require_live=True,
        )
        self.assertEqual(bad_prov["verdict"], "FAIL")
        self.assertFalse(bad_prov["suites"][0]["provenance_ok"])

    def test_ratchet_optional_in_tree_entries_and_unknown_rejected(self) -> None:
        base = json.loads(RATCHET_PATH.read_text(encoding="utf-8"))

        with_in_tree = json.loads(json.dumps(base))
        with_in_tree["suites"]["elysian-openssl-abi"] = {
            "group": "openssl3",
            "status": "executed",
            "min_passed": 5,
            "min_pass_rate_pct": 100.0,
            "max_failed": 0,
        }
        self.assertEqual(MOD.validate_ratchet(with_in_tree), [])

        regressed = MOD.evaluate_fixture(
            with_in_tree,
            {
                "results": {
                    "elysian-openssl-abi": {
                        "status": "executed",
                        "passed": 4,
                        "failed": 1,
                        "provenance": _good_provenance(),
                    }
                }
            },
            [MOD.SUITE_BY_ID["elysian-openssl-abi"]],
            require_live=True,
        )
        self.assertEqual(regressed["verdict"], "FAIL")
        joined = " ".join(regressed["suites"][0]["errors"])
        self.assertIn("min_passed", joined)
        self.assertIn("min_pass_rate_pct", joined)
        self.assertIn("max_failed", joined)

        bad_in_tree = json.loads(json.dumps(base))
        bad_in_tree["suites"]["elysian-libpipewire-abi"] = {
            "group": "systemd",
            "status": "bogus",
            "min_passed": -1,
            "min_pass_rate_pct": 101.0,
            "max_failed": "none",
        }
        errs = " ".join(MOD.validate_ratchet(bad_in_tree))
        self.assertIn("group", errs)
        self.assertIn("invalid status", errs)
        self.assertIn("min_passed", errs)
        self.assertIn("min_pass_rate_pct", errs)
        self.assertIn("max_failed", errs)

        unknown = json.loads(json.dumps(base))
        unknown["suites"]["does-not-exist"] = {
            "group": "openssl3",
            "status": "PendingLive",
            "min_passed": 0,
            "min_pass_rate_pct": 0.0,
            "max_failed": None,
        }
        self.assertTrue(any("does-not-exist" in e for e in MOD.validate_ratchet(unknown)))


if __name__ == "__main__":
    unittest.main()
