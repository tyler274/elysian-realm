#!/usr/bin/env python3
"""Unit tests for the unprivileged RR/UDB policy verifier and replay oracle."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import rr_ttd_oracle as mod


class UnprivRrOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = mod.UnprivRrPolicy()

    def test_full_oracle_passes(self) -> None:
        report = mod.run_oracle(self.policy)
        self.assertTrue(report["all_ok"], report)
        self.assertEqual(report["failed"], 0)
        self.assertGreaterEqual(report["passed"], 25)
        self.assertFalse(report["live_pmu_tested"])
        self.assertFalse(report["live_ptrace_tested"])
        self.assertEqual(report["schema"], mod.REPORT_SCHEMA)

    def test_trace_size_limit_enforced(self) -> None:
        with self.assertRaises(ValueError):
            mod.record_program(mod.SAMPLE_PROGRAM, seed=42, max_trace_bytes=128)

    def test_different_seeds_change_digest(self) -> None:
        l1, _ = mod.record_program(mod.SAMPLE_PROGRAM, seed=1)
        l2, _ = mod.record_program(mod.SAMPLE_PROGRAM, seed=2)
        self.assertNotEqual(l1.digest(), l2.digest())

    def test_policy_rejects_missing_schema_and_bool_int(self) -> None:
        bad = self.policy.to_dict()
        bad["perf_event_paranoid"] = True
        parsed, dec = mod.parse_policy(bad)
        self.assertIsNone(parsed)
        self.assertEqual(dec.code, "unsafe-perf-paranoid")

        bad2 = self.policy.to_dict()
        bad2["schema"] = "wrong/v0"
        parsed2, dec2 = mod.parse_policy(bad2)
        self.assertIsNone(parsed2)
        self.assertEqual(dec2.code, "invalid-schema")

    def test_attach_rejects_eac_lockdown_and_suidsafe(self) -> None:
        req = {
            "caller_uid": 1000,
            "target_uid": 1000,
            "caller_pid": 100,
            "target_pid": 101,
            "caller_groups": ["elysian-ttd"],
            "target_is_descendant": True,
            "target_dumpable": 1,
            "target_is_suid": False,
            "target_is_sgid": False,
            "target_has_elevated_caps": False,
            "target_eac_lockdown": True,
        }
        dec = mod.check_attach_request(self.policy, req)
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.code, "eac-lockdown-protected")

        req["target_eac_lockdown"] = False
        req["target_dumpable"] = 2
        dec2 = mod.check_attach_request(self.policy, req)
        self.assertFalse(dec2.allowed)
        self.assertEqual(dec2.code, "non-dumpable-target")

    def test_cli_verify_policy_and_wrap_fail_closed(self) -> None:
        script = os.path.join(os.path.dirname(__file__), "rr_ttd_oracle.py")
        with tempfile.TemporaryDirectory() as td:
            pol_path = os.path.join(td, "pol.json")
            pmu_path = os.path.join(td, "pmu.json")
            att_path = os.path.join(td, "att.json")
            out_path = os.path.join(td, "out.json")
            with open(pol_path, "w", encoding="utf-8") as fh:
                json.dump(self.policy.to_dict(), fh)
            with open(pmu_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "caller_groups": ["elysian-ttd"],
                        "event_type": "rcb_retired_cond_branches",
                        "exclude_kernel": 1,
                        "exclude_hv": 1,
                        "sample_kernel_ips": False,
                        "sample_period": 1000,
                        "requires_root": False,
                    },
                    fh,
                )
            with open(att_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "caller_uid": 1000,
                        "target_uid": 1000,
                        "caller_pid": 100,
                        "target_pid": 101,
                        "caller_groups": ["elysian-ttd"],
                        "target_is_descendant": True,
                        "target_dumpable": 1,
                        "target_is_suid": False,
                        "target_is_sgid": False,
                        "target_has_elevated_caps": False,
                        "target_eac_lockdown": False,
                    },
                    fh,
                )

            ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "verify-policy",
                    "--policy",
                    pol_path,
                    "--pmu-request",
                    pmu_path,
                    "--attach-request",
                    att_path,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertTrue(json.loads(ok.stdout)["all_ok"])

            ora = subprocess.run(
                [sys.executable, "-B", script, "oracle", "--policy", pol_path, "--out-json", out_path],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ora.returncode, 0, ora.stdout + ora.stderr)
            self.assertTrue(os.path.isfile(out_path))

            # Positive wrap runs echo safely without root.
            wrap_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "wrap",
                    "--policy",
                    pol_path,
                    "--pmu-request",
                    pmu_path,
                    "--attach-request",
                    att_path,
                    "--",
                    sys.executable,
                    "-c",
                    "print('WRAP_OK')",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(wrap_ok.returncode, 0, wrap_ok.stderr)
            self.assertEqual(wrap_ok.stdout.strip(), "WRAP_OK")

            # Negative wrap refuses kernel PMU sampling before execvp.
            with open(pmu_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "caller_groups": ["elysian-ttd"],
                        "event_type": "rcb_retired_cond_branches",
                        "exclude_kernel": 0,
                        "exclude_hv": 1,
                        "sample_kernel_ips": False,
                        "sample_period": 1000,
                        "requires_root": False,
                    },
                    fh,
                )
            wrap_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    script,
                    "wrap",
                    "--policy",
                    pol_path,
                    "--pmu-request",
                    pmu_path,
                    "--attach-request",
                    att_path,
                    "--",
                    sys.executable,
                    "-c",
                    "print('SHOULD_NOT_RUN')",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(wrap_bad.returncode, 0)
            self.assertNotIn("SHOULD_NOT_RUN", wrap_bad.stdout)
            self.assertIn("kernel-pmu-denied", wrap_bad.stderr)

    def test_plan_subcommand(self) -> None:
        script = os.path.join(os.path.dirname(__file__), "rr_ttd_oracle.py")
        res = subprocess.run(
            [sys.executable, "-B", script, "plan"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["policy_schema"], mod.POLICY_SCHEMA)


if __name__ == "__main__":
    unittest.main()
