#!/usr/bin/env python3
"""Offline unit tests for `hid_app_e2e.py` and `hid_regression_compare.py` (`DAB-731`)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import hid_app_e2e as suite  # noqa: E402
import hid_regression_compare as cmp_mod  # noqa: E402


def _sample_report() -> dict:
    return {
        "schema": suite.SCHEMA,
        "mode": "headless",
        "anti_clobber_ok": True,
        "checks": {name: {"status": "pass", "detail": "ok"} for name in suite.EXPECTED_CHECKS},
        "latencies_ms": {
            "sddm_hid_login": 10000.0,
            "konsole_hid_and_clipboard": 5000.0,
            "dolphin_file_ops": 6000.0,
            "kate_edit_save": 5500.0,
        },
        "frame_hashes": {
            "hid-01-sddm-login": "a" * 64,
            "hid-02-desktop": "b" * 64,
        },
        "health": {
            "failed_system_units": 0,
            "failed_user_units": 0,
            "coredumps": 0,
            "real_journal_errors": 0,
        },
        "overall": {"verdict": "pass", "exit_code": 0},
    }


class HidAppE2ETests(unittest.TestCase):
    def test_display_args_headless_and_watch(self) -> None:
        self.assertEqual(suite.build_display_args(None), ["-display", "none"])
        self.assertEqual(suite.build_display_args("vnc=127.0.0.1:1"), ["-display", "vnc=127.0.0.1:1"])
        self.assertEqual(suite.build_display_args("vnc=:2"), ["-display", "vnc=:2"])
        self.assertEqual(
            suite.build_display_args("spice=5930"),
            ["-display", "none", "-spice", "port=5930,addr=127.0.0.1,disable-ticketing=on"],
        )
        for bad in ("sdl", "vnc=badhost", "spice=80", "spice=notaport"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    suite.build_display_args(bad)

    def test_validate_hid_report(self) -> None:
        rep = _sample_report()
        self.assertEqual(suite.validate_hid_report(rep), [])
        broken = dict(rep)
        broken["schema"] = "wrong/v0"
        self.assertTrue(suite.validate_hid_report(broken))

    def test_regression_compare_pass_and_failures(self) -> None:
        base = _sample_report()
        cur_ok = _sample_report()
        cur_ok["latencies_ms"]["konsole_hid_and_clipboard"] = 5800.0
        cur_ok["frame_hashes"]["hid-02-desktop"] = "c" * 64
        res_ok = cmp_mod.compare_reports(base, cur_ok)
        self.assertEqual(res_ok["overall"]["verdict"], "pass")
        self.assertEqual(res_ok["frame_hash_diffs"], ["hid-02-desktop"])

        res_frame_fail = cmp_mod.compare_reports(base, cur_ok, require_frame_match=True)
        self.assertEqual(res_frame_fail["overall"]["verdict"], "fail")
        self.assertEqual(res_frame_fail["regressions"][0]["kind"], "frame_hash_mismatch")

        cur_slow = _sample_report()
        cur_slow["latencies_ms"]["sddm_hid_login"] = 16000.0  # +6000ms (+60%)
        res_slow = cmp_mod.compare_reports(base, cur_slow, max_latency_regression_pct=25.0, max_latency_delta_ms=1500.0)
        self.assertEqual(res_slow["overall"]["verdict"], "fail")
        self.assertEqual(res_slow["regressions"][0]["kind"], "latency_regression")

        cur_err = _sample_report()
        cur_err["health"]["real_journal_errors"] = 1
        cur_err["checks"]["kate_edit_save"]["status"] = "fail"
        res_err = cmp_mod.compare_reports(base, cur_err)
        self.assertEqual(res_err["overall"]["verdict"], "fail")
        kinds = {r["kind"] for r in res_err["regressions"]}
        self.assertIn("check_fail", kinds)
        self.assertIn("health_nonzero", kinds)

    def test_regression_compare_cli_invalid_input_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            good = Path(td) / "good.json"
            bad.write_text("{not-json", encoding="utf-8")
            good.write_text(json.dumps(_sample_report()), encoding="utf-8")
            rc = cmp_mod.main(["--baseline", str(bad), "--current", str(good)])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
