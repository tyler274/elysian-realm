#!/usr/bin/env python3
"""Offline unit tests for scripts/run-firefox-golden-oracle.py (DAB-3679)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "run-firefox-golden-oracle.py"
RATCHET_PATH = pathlib.Path(__file__).resolve().parent.parent / "formal" / "firefox-golden-ratchet.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("run_firefox_golden_oracle", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ORACLE = _load_module()


def _passing_fixture(download_sha: str | None = None) -> dict:
    digest = download_sha or hashlib.sha256(b"firefox-golden-sample").hexdigest()
    return {
        "provenance": {
            "linker_name": "ElyLD 0.1.0",
            "elyld_verified": True,
            "allocator_name": "ElyMalloc",
            "elymalloc_verified": True,
            "libelymalloc_mapped": True,
        },
        "scenarios": {
            "wayland-vulkan-webrender": {
                "wayland_connected": True,
                "webrender_backend": "vulkan",
                "software_fallback": False,
                "frames_presented": 120,
            },
            "media-pipewire-inhibit": {
                "video_codecs": ["h264", "av1"],
                "audio_codecs": ["opus"],
                "pipewire_active": True,
                "inhibit_active": True,
                "dropped_frames_bps": 10,
            },
            "tls-download-filechooser": {
                "tls_verified": True,
                "filechooser_portal_used": True,
                "expected_sha256": digest,
                "actual_sha256": digest,
            },
            "wasm-jit-sab-simd128": {
                "wasm_jit_wx": True,
                "shared_array_buffer_atomics": True,
                "simd128": True,
                "wx_violations": 0,
            },
            "xdg-portals-matrix": {
                "FileChooser": "implemented",
                "ScreenCast": "implemented",
                "OpenURI": "implemented",
                "Notification": "implemented",
                "Settings": "implemented",
                "Inhibit": "implemented",
                "Secret": "fail-closed",
            },
            "upstream-firefox-suites": {
                "xpcshell": {"passed": 100, "failed": 0, "skipped": 2},
                "mochitest": {"passed": 50, "failed": 1, "skipped": 0},
                "reftest": {"passed": 40, "failed": 0, "skipped": 1},
                "wpt": {"passed": 200, "failed": 4, "skipped": 5},
                "jit-test": {"passed": 300, "failed": 0, "skipped": 0},
            },
        },
    }


class TestFirefoxGoldenOracle(unittest.TestCase):
    def setUp(self) -> None:
        self.ratchet = ORACLE.read_json_safe(RATCHET_PATH)
        ORACLE.validate_ratchet(self.ratchet)

    def test_repo_ratchet_initial_floors_are_pending_live_zero(self) -> None:
        self.assertEqual(self.ratchet["status"], "PendingLive")
        self.assertEqual(self.ratchet["min_scenarios_passed"], 0)
        self.assertTrue(self.ratchet["require_elyld"])
        self.assertTrue(self.ratchet["require_elymalloc"])
        for suite in ORACLE.UPSTREAM_SUITES:
            self.assertEqual(self.ratchet["suites"][suite]["min_passed"], 0)
            self.assertEqual(self.ratchet["suites"][suite]["min_pass_rate_bps"], 0)

    def test_passing_fixture_and_real_sha256_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dl = pathlib.Path(tmp) / "download.bin"
            dl.write_bytes(b"verified-payload")
            expected = hashlib.sha256(b"verified-payload").hexdigest()
            fix = _passing_fixture(expected)
            fix["scenarios"]["tls-download-filechooser"]["actual_sha256"] = ""
            fix["scenarios"]["tls-download-filechooser"]["download_path"] = str(dl)
            report = ORACLE.evaluate_fixture(fix, self.ratchet)
            self.assertEqual(report["overall_status"], "pass")
            self.assertEqual(report["summary"]["passed"], 6)
            self.assertEqual(report["summary"]["failed"], 0)
            self.assertEqual(report["summary"]["pending"], 0)

    def test_provenance_rejects_fallback_linker_and_missing_elymalloc(self) -> None:
        fix = _passing_fixture()
        fix["provenance"]["linker_name"] = "GNU ld.lld 19"
        report = ORACLE.evaluate_fixture(fix, self.ratchet)
        self.assertEqual(report["overall_status"], "fail")
        self.assertFalse(report["provenance"]["elyld_ok"])

        fix2 = _passing_fixture()
        fix2["provenance"]["libelymalloc_mapped"] = False
        report2 = ORACLE.evaluate_fixture(fix2, self.ratchet)
        self.assertEqual(report2["overall_status"], "fail")
        self.assertFalse(report2["provenance"]["elymalloc_ok"])

    def test_scenario_failures_and_secret_portal_policy(self) -> None:
        fix = _passing_fixture()
        fix["scenarios"]["wayland-vulkan-webrender"]["software_fallback"] = True
        fix["scenarios"]["media-pipewire-inhibit"]["dropped_frames_bps"] = 999
        fix["scenarios"]["tls-download-filechooser"]["actual_sha256"] = "0" * 64
        fix["scenarios"]["wasm-jit-sab-simd128"]["wx_violations"] = 1
        fix["scenarios"]["xdg-portals-matrix"]["Secret"] = "stubbed"
        report = ORACLE.evaluate_fixture(fix, self.ratchet)
        self.assertEqual(report["overall_status"], "fail")
        failed = {s["id"] for s in report["scenarios"] if s["status"] == "fail"}
        self.assertEqual(
            failed,
            {
                "wayland-vulkan-webrender",
                "media-pipewire-inhibit",
                "tls-download-filechooser",
                "wasm-jit-sab-simd128",
                "xdg-portals-matrix",
            },
        )

    def test_monotonic_ratchet_upgrade_and_regression_block(self) -> None:
        fix = _passing_fixture()
        rep = ORACLE.evaluate_fixture(fix, self.ratchet)
        raised = ORACLE.compute_updated_ratchet(self.ratchet, rep)
        self.assertEqual(raised["status"], "Active")
        self.assertEqual(raised["min_scenarios_passed"], 6)
        self.assertEqual(raised["suites"]["xpcshell"]["min_passed"], 100)
        self.assertEqual(raised["suites"]["xpcshell"]["min_pass_rate_bps"], 10_000)

        regressed = _passing_fixture()
        regressed["scenarios"]["upstream-firefox-suites"]["xpcshell"]["passed"] = 90
        reg_report = ORACLE.evaluate_fixture(regressed, raised)
        self.assertEqual(reg_report["overall_status"], "fail")
        with self.assertRaises(ORACLE.OracleError):
            ORACLE.compute_updated_ratchet(raised, reg_report)

    def test_symlink_rejection_and_atomic_output_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "real.json"
            target.write_text(json.dumps(_passing_fixture()), encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ORACLE.OracleError):
                ORACLE.read_json_safe(link)
            out_link = root / "out_link.md"
            out_link.symlink_to(target)
            with self.assertRaises(ORACLE.OracleError):
                ORACLE.atomic_write_text(out_link, "blocked\n")

            out_md = root / "report.md"
            rc = ORACLE.main(
                [
                    "--ratchet-file",
                    str(RATCHET_PATH),
                    "--offline-fixture",
                    str(target),
                    "--format",
                    "markdown",
                    "--output",
                    str(out_md),
                ]
            )
            self.assertEqual(rc, 0)
            text = out_md.read_text(encoding="utf-8")
            self.assertIn("Overall status: `pass`", text)
            self.assertNotIn("\u2014", text)

    def test_dry_run_and_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = pathlib.Path(tmp) / "dry.json"
            self.assertEqual(
                ORACLE.main(
                    [
                        "--ratchet-file",
                        str(RATCHET_PATH),
                        "--dry-run",
                        "--output",
                        str(out_json),
                    ]
                ),
                0,
            )
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["overall_status"], "PendingLive")
            self.assertEqual(len(payload["scenarios"]), 6)
            self.assertEqual(
                ORACLE.main(
                    [
                        "--ratchet-file",
                        str(RATCHET_PATH),
                        "--dry-run",
                        "--strict",
                        "--output",
                        str(out_json),
                    ]
                ),
                2,
            )

    def test_missing_scenarios_report_pending_live(self) -> None:
        partial = _passing_fixture()
        del partial["scenarios"]["wasm-jit-sab-simd128"]
        report = ORACLE.evaluate_fixture(partial, self.ratchet)
        self.assertEqual(report["overall_status"], "PendingLive")
        self.assertEqual(report["summary"]["pending"], 1)


if __name__ == "__main__":
    unittest.main()
