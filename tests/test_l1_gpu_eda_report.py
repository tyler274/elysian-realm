"""Schema and hygiene tests for Wave 89 Track 89D GPU/EDA report."""

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPORT_PATH = ROOT / "tests" / "l1-gpu-eda-report.json"
BASELINE_PATH = ROOT / "tests" / "cuda-conformance-baseline.json"


class TestL1GpuEdaReport(unittest.TestCase):
    def setUp(self) -> None:
        self.report_text = REPORT_PATH.read_text(encoding="utf-8")
        self.report = json.loads(self.report_text)
        self.baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))

    def test_schema_and_no_failures(self) -> None:
        self.assertEqual(self.report["schema"], "l1-gpu-eda-report/v1")
        self.assertEqual(self.report["ticket"], "DAB-1578")
        for crate, stats in self.report["conformance_crates"].items():
            self.assertEqual(stats["failed"], 0, crate)
            self.assertGreater(stats["passed"], 0, crate)
        for crate, stats in self.report["pnr_sta_cpu_verifiers_and_bench"]["unit_tests"].items():
            self.assertEqual(stats["failed"], 0, crate)
            self.assertGreater(stats["passed"], 0, crate)

    def test_icd_isolation_and_ml_error_bounds(self) -> None:
        matrix = self.report["host_icd_matrix"]
        self.assertEqual(matrix["nvidia_rtx_4090"]["status"], "hardware_blocked")
        self.assertEqual(self.report["l1_vm_probe"]["status"], "env_blocked")
        for icd in ("lavapipe", "radeon_610m_igpu"):
            entry = matrix[icd]
            self.assertEqual(entry["status"], "pass", icd)
            self.assertEqual(entry["cuda_vk_failed"], 0, icd)
            self.assertEqual(entry["pipelines_created"], 160, icd)
            self.assertEqual(len(entry["ml_shims"]), 12, icd)
            for op, metrics in entry["ml_shims"].items():
                self.assertLessEqual(metrics["max_err"], 1e-6, f"{icd}:{op}")

    def test_pnr_sta_budgets_and_baseline_sync(self) -> None:
        benches = self.report["pnr_sta_cpu_verifiers_and_bench"]["bench_metrics"]
        self.assertEqual(len(benches), 6)
        for name, m in benches.items():
            self.assertTrue(m["within_budget_p99"], name)
        host_crates = self.baseline["host_crates"]
        for key in ("elysian-cuda-vk-core", "elysian-cuda-vk-lavapipe", "elysian-cuda-vk-radeon-igpu"):
            self.assertIn(key, host_crates)
            self.assertEqual(host_crates[key]["failed"], 0, key)
        self.assertEqual(
            self.baseline["external_suites"]["rtx4090_live_passthru_89d"]["status"],
            "hardware_blocked",
        )

    def test_hygiene_no_secrets_paths_or_dashes(self) -> None:
        for forbidden in ("\u2014", "\u2013", "/home/", "BEGIN ", "ssh-ed25519"):
            self.assertNotIn(forbidden, self.report_text)


if __name__ == "__main__":
    unittest.main()
