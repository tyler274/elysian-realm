"""Offline schema and baseline consistency tests for Wave 89E L1 FPGA E2E reports."""

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestL1FpgaStudioE2e(unittest.TestCase):
    def setUp(self) -> None:
        self.report = json.loads((ROOT / "tests" / "l1-fpga-studio-e2e.json").read_text(encoding="utf-8"))
        self.baseline = json.loads((ROOT / "tests" / "eda-conformance-baseline.json").read_text(encoding="utf-8"))

    def test_schema_and_ticket(self) -> None:
        self.assertEqual(self.report["schema"], "elysian-l1-fpga-studio-e2e/v1")
        self.assertEqual(self.baseline["schema"], "elysian-eda-conformance-baseline/v1")
        self.assertEqual(self.report["ticket"], "DAB-1579")
        self.assertEqual(self.baseline["ticket"], "DAB-1579")

    def test_all_twenty_crates_passed_without_failures(self) -> None:
        totals = self.report["totals"]
        self.assertEqual(totals["crate_count"], 20)
        self.assertEqual(totals["crates_passed"], 20)
        self.assertEqual(totals["crates_failed"], 0)
        self.assertEqual(totals["tests_failed"], 0)
        self.assertGreaterEqual(totals["tests_passed"], 88)
        self.assertEqual(len(self.report["crates"]), 20)
        sum_passed = sum(v["passed"] for v in self.report["crates"].values())
        self.assertEqual(sum_passed, totals["tests_passed"])

    def test_flows_and_baseline_consistency(self) -> None:
        flows = self.report["e2e_flows"]
        for key in (
            "mock_fabric_pr_dfx_swap",
            "eda_lsp_and_zed_studio",
            "mock_jtag_xvc_dap",
            "fpga_mcp_closed_loop",
            "synth_pnr_sta_and_vendor_dbs",
        ):
            self.assertEqual(flows[key]["status"], "pass")
            self.assertEqual(flows[key]["tests_failed"], 0)
            self.assertGreater(flows[key]["tests_passed"], 0)

        floor = self.baseline["non_regressing_floor"]
        self.assertEqual(floor["crate_count"], self.report["totals"]["crate_count"])
        self.assertEqual(floor["crates_passed"], self.report["totals"]["crates_passed"])
        self.assertEqual(floor["tests_passed"], self.report["totals"]["tests_passed"])
        self.assertEqual(floor["crates_failed"], 0)
        self.assertEqual(floor["tests_failed"], 0)
        self.assertEqual(set(self.baseline["crates"].keys()), set(self.report["crates"].keys()))

    def test_hardware_blocked_gates_honestly_reported(self) -> None:
        flows = self.report["e2e_flows"]
        for gate in ("usb_passthrough_non_storage", "physical_ultra96v2_hil"):
            self.assertEqual(flows[gate]["status"], "hardware-blocked")
            self.assertIn("[hardware-blocked]", flows[gate]["reason"])
            self.assertIn(gate, self.baseline["hardware_blocked_gates"])


if __name__ == "__main__":
    unittest.main()
