"""Pure-stdlib unit tests (pytest-compatible) for cuda-vk-compat-e2e (DAB-800)."""

from __future__ import annotations

import unittest

import ratchet_check
import run_compat


def _make_matrix(status_map: dict[tuple[str, str, str], str]) -> dict:
    toolkits: dict[str, dict[str, dict[str, dict]]] = {}
    for (tk, linkage, prog), status in status_map.items():
        entry: dict = {"status": status}
        if status != "pass":
            entry["reason"] = f"test_{status}"
        toolkits.setdefault(tk, {}).setdefault(linkage, {})[prog] = entry
    return {
        "schema": ratchet_check.SCHEMA,
        "generated_by": "unit-test",
        "toolkits": toolkits,
    }


class GoldenAndClassifierTests(unittest.TestCase):
    def test_expected_goldens_match_evaluate_result(self) -> None:
        goldens = run_compat.expected_values()
        for prog, spec in goldens.items():
            lines = [f"PROGRAM={prog}"]
            for k, v in spec.get("ints", {}).items():
                lines.append(f"{k}={v}")
            for k, v in spec.get("strings", {}).items():
                lines.append(f"{k}={v}")
            for k, v in spec.get("floats", {}).items():
                lines.append(f"{k}={v:.6f}")
            res = run_compat.evaluate_result(prog, 0, "\n".join(lines) + "\n", "")
            self.assertEqual(res["status"], "pass", msg=f"{prog}: {res}")

    def test_golden_mismatch_fails(self) -> None:
        res = run_compat.evaluate_result(
            "shared_reduce",
            0,
            "PROGRAM=shared_reduce\nN=64\nSUM=9999.0\n",
            "",
        )
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["reason"], "golden_mismatch")

    def test_device_props_and_nvml_validation(self) -> None:
        ok_dev = run_compat.evaluate_result(
            "device_props",
            0,
            "PROGRAM=device_props\nDEVICE_COUNT=1\nNAME=llvmpipe\nMAJOR=8\nMINOR=0\nWARP_SIZE=32\nTOTAL_GLOBAL_MEM=1073741824\n",
            "",
        )
        self.assertEqual(ok_dev["status"], "pass")

        bad_dev = run_compat.evaluate_result(
            "device_props",
            0,
            "PROGRAM=device_props\nDEVICE_COUNT=1\nNAME=llvmpipe\nMAJOR=8\nMINOR=0\nWARP_SIZE=64\nTOTAL_GLOBAL_MEM=1073741824\n",
            "",
        )
        self.assertEqual(bad_dev["status"], "fail")

        ok_nvml = run_compat.evaluate_result(
            "nvml_query",
            0,
            "PROGRAM=nvml_query\nDEVICE_COUNT=1\nNAME=llvmpipe\nUUID=GPU-1234\nMEM_TOTAL=1073741824\nDRIVER_VERSION=570.00\n",
            "",
        )
        self.assertEqual(ok_nvml["status"], "pass")

    def test_sass_only_fail_closed_contract(self) -> None:
        ok = run_compat.evaluate_result(
            "sass_only_fail_closed",
            0,
            "PROGRAM=sass_only_fail_closed\nFAIL_CLOSED_ERROR=209\nFAIL_CLOSED_NAME=cudaErrorNoKernelImageForDevice\n",
            "",
        )
        self.assertEqual(ok["status"], "pass")

        bad = run_compat.evaluate_result(
            "sass_only_fail_closed",
            1,
            "",
            "UNEXPECTED_SUCCESS: SASS-only kernel launched without PTX\n",
        )
        self.assertEqual(bad["status"], "xfail")
        self.assertEqual(bad["reason"], "unexpected_success")

    def test_classify_failure_reasons(self) -> None:
        reason, _ = run_compat.classify_failure(
            127,
            "",
            "./vector_add: error while loading shared libraries: libcudart.so.13: cannot open shared object file: No such file or directory",
        )
        self.assertEqual(reason, "missing_soname:libcudart.so.13")

        reason, detail = run_compat.classify_failure(
            127,
            "",
            "./device_props: libcudart.so.12: no version information available\n"
            "./device_props: symbol lookup error: undefined symbol: cudaGetDeviceProperties_v2, version libcudart.so.12",
        )
        self.assertEqual(reason, "undefined_symbol:cudaGetDeviceProperties_v2")
        self.assertIn("undefined symbol", detail)

        reason, _ = run_compat.classify_failure(
            10,
            "",
            "cuGetExportTable unsupported UUID 89c54f9e-5a8b-4a3c-9f0d-1234567890ab",
        )
        self.assertEqual(
            reason,
            "missing_export_table_uuid:89c54f9e-5a8b-4a3c-9f0d-1234567890ab",
        )

        reason, _ = run_compat.classify_failure(-11, "", "")
        self.assertEqual(reason, "crash:SIGSEGV")


class RatchetTests(unittest.TestCase):
    def test_same_matrix_passes(self) -> None:
        m = _make_matrix({
            ("12.9", "shared", "vector_add"): "pass",
            ("12.9", "static", "vector_add"): "xfail",
        })
        errors, improvements = ratchet_check.compare_matrices(m, m)
        self.assertEqual(errors, [])
        self.assertEqual(improvements, [])

    def test_xfail_shrinking_to_pass_allowed(self) -> None:
        base = _make_matrix({
            ("12.9", "shared", "vector_add"): "pass",
            ("12.9", "static", "vector_add"): "xfail",
        })
        obs = _make_matrix({
            ("12.9", "shared", "vector_add"): "pass",
            ("12.9", "static", "vector_add"): "pass",
        })
        errors, improvements = ratchet_check.compare_matrices(base, obs)
        self.assertEqual(errors, [])
        self.assertEqual(len(improvements), 1)

    def test_pass_to_xfail_rejected(self) -> None:
        base = _make_matrix({("12.9", "shared", "vector_add"): "pass"})
        obs = _make_matrix({("12.9", "shared", "vector_add"): "xfail"})
        errors, _ = ratchet_check.compare_matrices(base, obs)
        self.assertTrue(any("regression pass -> xfail" in e for e in errors))

    def test_xfail_to_fail_rejected(self) -> None:
        base = _make_matrix({("12.9", "static", "vector_add"): "xfail"})
        obs = _make_matrix({("12.9", "static", "vector_add"): "fail"})
        errors, _ = ratchet_check.compare_matrices(base, obs)
        self.assertTrue(any("regression xfail -> fail" in e for e in errors))

    def test_xfail_with_matching_known_fail_reason_allowed(self) -> None:
        base = {
            "schema": ratchet_check.SCHEMA,
            "generated_by": "unit-test",
            "toolkits": {
                "12.9": {
                    "shared": {
                        "cuda_graphs": {
                            "status": "xfail",
                            "reason": "golden_mismatch",
                            "detail": "known pre-existing bug",
                        }
                    }
                }
            },
        }
        obs = {
            "schema": ratchet_check.SCHEMA,
            "generated_by": "unit-test",
            "toolkits": {
                "12.9": {
                    "shared": {
                        "cuda_graphs": {
                            "status": "fail",
                            "reason": "golden_mismatch",
                            "detail": "SAMPLE_0: got 0.0 != 14.0",
                        }
                    }
                }
            },
        }
        errors, _ = ratchet_check.compare_matrices(base, obs)
        self.assertEqual(errors, [])

    def test_new_xfail_rejected_new_pass_allowed(self) -> None:
        base = _make_matrix({("12.9", "shared", "vector_add"): "pass"})
        obs_bad = _make_matrix({
            ("12.9", "shared", "vector_add"): "pass",
            ("13.5", "shared", "vector_add"): "xfail",
        })
        errors, _ = ratchet_check.compare_matrices(base, obs_bad)
        self.assertTrue(any("new non-passing entry" in e for e in errors))

        obs_ok = _make_matrix({
            ("12.9", "shared", "vector_add"): "pass",
            ("13.5", "shared", "vector_add"): "pass",
        })
        errors, improvements = ratchet_check.compare_matrices(base, obs_ok)
        self.assertEqual(errors, [])
        self.assertEqual(len(improvements), 1)

    def test_subset_ignores_other_toolkits(self) -> None:
        base = _make_matrix({
            ("12.6", "shared", "vector_add"): "pass",
            ("12.9", "shared", "vector_add"): "pass",
        })
        obs = _make_matrix({("12.9", "shared", "vector_add"): "pass"})
        errors_full, _ = ratchet_check.compare_matrices(base, obs, subset=False)
        self.assertTrue(any("missing entry" in e for e in errors_full))
        errors_sub, _ = ratchet_check.compare_matrices(base, obs, subset=True)
        self.assertEqual(errors_sub, [])


if __name__ == "__main__":
    unittest.main()
