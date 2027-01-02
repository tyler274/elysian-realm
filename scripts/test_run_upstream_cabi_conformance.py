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
        self.assertEqual(report["totals"]["selected"], 22)
        self.assertEqual(report["totals"]["executed"], 0)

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


if __name__ == "__main__":
    unittest.main()
