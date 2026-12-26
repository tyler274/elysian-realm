"""Validation tests for tests/l1-hotswap-chaos-report.json (DAB-1577)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = REPO_ROOT / "tests" / "l1-hotswap-chaos-report.json"


class TestL1HotswapChaosReport(unittest.TestCase):
    def test_schema_and_isolation_guards(self) -> None:
        raw = REPORT_PATH.read_text(encoding="utf-8")
        for forbidden in ("/dev/disk/by-id", "PRIVATE KEY", "ghp_", "lin_api_", "\u2014"):
            self.assertNotIn(forbidden, raw)
        data = json.loads(raw)
        self.assertEqual(data["schema"], "l1-hotswap-chaos-report/v1")
        self.assertEqual(data["ticket"], "DAB-1577")
        env = data["environment"]
        self.assertEqual(env["l1_kvm_nested"], "1")
        self.assertFalse(env["l1_rebooted"])
        self.assertFalse(env["subhost_reset_invoked"])

    def test_live_qmp_chaos_and_honest_hw_blocks(self) -> None:
        data = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        qmp = data["live_l1_to_l2_qmp_chaos"]
        self.assertEqual(qmp["cpu_hotplug_add"]["status"], "passed")
        self.assertEqual(qmp["cpu_hotplug_add"]["after_add_vcpus"], 2)
        self.assertEqual(qmp["pcie_nvme_hot_add"]["status"], "passed")
        self.assertEqual(qmp["pcie_nvme_surprise_pull"]["status"], "passed")
        self.assertTrue(qmp["pcie_nvme_surprise_pull"]["absent_after_del"])
        self.assertEqual(qmp["cxl_physical_hot_swap"]["status"], "hardware_blocked")
        self.assertEqual(qmp["thunderbolt_usb4_surprise_pull"]["status"], "hardware_blocked")

    def test_host_crates_and_cutover_profiles_match_baselines(self) -> None:
        data = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        for crate, entry in data["host_model_crates"].items():
            with self.subTest(crate=crate):
                self.assertEqual(entry["status"], "passed")
                self.assertEqual(entry["failed"], 0)
                self.assertGreater(entry["passed"], 0)
        for device, entry in data["cutover_gate_profiles"].items():
            with self.subTest(device=device):
                baseline_path = REPO_ROOT / entry["baseline_file"]
                base = json.loads(baseline_path.read_text(encoding="utf-8"))
                self.assertEqual(base["device_id"], device)
                self.assertEqual(
                    entry["passed_emulated_stub_count"],
                    base["summary"]["passed_emulated_stub_count"],
                )
                self.assertEqual(
                    entry["passed_real_hw_passthrough_count"],
                    base["summary"]["passed_real_hw_passthrough_count"],
                )
                self.assertEqual(
                    entry["remaining_bare_metal_only_count"],
                    base["summary"]["remaining_bare_metal_only_count"],
                )
                self.assertEqual(entry["status"], "hardware_blocked")


if __name__ == "__main__":
    unittest.main()
