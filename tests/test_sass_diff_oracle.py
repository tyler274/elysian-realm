"""Offline unit tests for scripts/sass_diff_oracle.py and tests/sass-decode-baseline.json."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sass_diff_oracle as oracle  # noqa: E402


class TestSassDiffOracle(unittest.TestCase):
    def test_synthetic_fixture_and_baseline_consistency(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "sass_diff_synthetic.json"
        baseline_path = ROOT / "tests" / "sass-decode-baseline.json"
        live = oracle.evaluate_synthetic_fixture(str(fixture))
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))

        self.assertEqual(live["schema"], "elysian-sass-decode-baseline/v1")
        self.assertEqual(baseline["schema"], "elysian-sass-decode-baseline/v1")
        self.assertEqual(baseline["ticket"], "DAB-1605")
        self.assertEqual(live["synthetic_suite"]["cases_failed"], 0)
        self.assertEqual(live["synthetic_suite"]["case_count"], 5)
        self.assertEqual(live["synthetic_suite"]["cases_passed"], 5)
        self.assertEqual(baseline["synthetic_suite"], live["synthetic_suite"])
        self.assertFalse(baseline["proprietary_vendor_tables_included"])
        self.assertFalse(baseline["nvidia_binaries_committed"])

    def test_normalize_and_compare_mismatch_kinds(self) -> None:
        ref = oracle.parse_disasm_text("/*0000*/ @P0 FFMA R1, R2, R3, R4;\nEXIT;")
        cand_same = oracle.parse_disasm_text("@P0 FFMA R1, R2, R3, R4 // ok\nEXIT")
        self.assertEqual(oracle.compare_instruction_streams(ref, cand_same)["status"], "pass")

        cand_pred = oracle.parse_disasm_text("@P1 FFMA R1, R2, R3, R4;\nEXIT;")
        diff = oracle.compare_instruction_streams(ref, cand_pred)
        self.assertEqual(diff["status"], "mismatch")
        self.assertEqual(diff["mismatches"][0]["kind"], "operand_or_pred_mismatch")

        cand_op = oracle.parse_disasm_text("@P0 FMUL R1, R2, R3;\nEXIT;")
        diff_op = oracle.compare_instruction_streams(ref, cand_op)
        self.assertEqual(diff_op["mismatches"][0]["kind"], "opcode_mismatch")

    def test_path_and_tool_security_rejections(self) -> None:
        for bad in ("../etc/passwd", "-rf", "foo\x00bar", ""):
            with self.assertRaises(oracle.OracleError):
                oracle.validate_safe_path(bad, must_exist=False)

        with self.assertRaises(oracle.OracleError):
            oracle.probe_external_tool("sh")

        with self.assertRaises(oracle.OracleError):
            oracle.run_external_tool("bash", "tests/fixtures/sass_diff_synthetic.json")

        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "real.bin"
            target.write_bytes(b"ok")
            link = pathlib.Path(td) / "sym.bin"
            link.symlink_to(target)
            with self.assertRaises(oracle.OracleError):
                oracle.validate_safe_path(str(link), must_exist=True)

    def test_fake_external_cli_invocation_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cubin = pathlib.Path(td) / "dummy.cubin"
            cubin.write_bytes(b"\x7fELFdummy")

            stub = pathlib.Path(td) / "fake_nvdisasm.py"
            stub.write_text(
                "#!/usr/bin/env python3\n"
                "print('/*0000*/ IADD3 R1, R2, R3, RZ ;')\n"
                "print('/*0010*/ EXIT ;')\n",
                encoding="utf-8",
            )
            stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

            res = oracle.run_external_tool(
                "nvdisasm",
                str(cubin),
                timeout_s=5.0,
                _tool_override=str(stub),
            )
            self.assertEqual(res["status"], "ok")
            self.assertEqual(len(res["instructions"]), 2)
            self.assertEqual(res["instructions"][0]["opcode"], "IADD3")

            slow = pathlib.Path(td) / "slow_nvdisasm.py"
            slow.write_text(
                "#!/usr/bin/env python3\nimport time\ntime.sleep(2)\n",
                encoding="utf-8",
            )
            slow.chmod(slow.stat().st_mode | stat.S_IXUSR)
            with self.assertRaises(oracle.OracleError):
                oracle.run_external_tool(
                    "nvdisasm",
                    str(cubin),
                    timeout_s=0.1,
                    _tool_override=str(slow),
                )

    def test_env_blocked_when_cli_missing_on_empty_path(self) -> None:
        old_path = os.environ.get("PATH")
        try:
            os.environ["PATH"] = ""
            p1 = oracle.probe_external_tool("cuobjdump")
            p2 = oracle.probe_external_tool("nvdisasm")
            self.assertEqual(p1["status"], "env-blocked")
            self.assertEqual(p2["status"], "env-blocked")
            self.assertIn("[env-blocked]", p1["reason"])
            self.assertIn("[env-blocked]", p2["reason"])
        finally:
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path


if __name__ == "__main__":
    unittest.main()
