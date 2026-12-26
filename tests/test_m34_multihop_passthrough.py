#!/usr/bin/env python3
"""Schema and safety validator for tests/m34-multihop-passthrough-report.json."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

REPORT_PATH = pathlib.Path(__file__).resolve().parent / "m34-multihop-passthrough-report.json"

DENIED_STORAGE_IDS = {"144d:a80a", "144d:a80c"}
OPT_IN_IDS = {"10de:2684", "10de:22ba", "1002:13c0", "0bda:9210"}
FORBIDDEN_SERIAL_KEYS = {"serial", "drive_serial", "nvme_serial", "uuid", "wwn", "access_code", "token"}
# Disallow em/en dashes and obvious secret/serial leaks.
FORBIDDEN_CHARS = ("\u2014", "\u2013")


class TestM34MultihopPassthroughReport(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = REPORT_PATH.read_text(encoding="utf-8")
        self.data = json.loads(self.raw)

    def test_schema_and_ticket(self) -> None:
        self.assertEqual(self.data.get("schema"), "m34-multihop-passthrough-report/v1")
        self.assertEqual(self.data.get("ticket"), "DAB-1633")
        self.assertEqual(self.data.get("crate"), "elysian-multihop-vfio")
        self.assertEqual(self.data.get("license"), "MIT OR Apache-2.0")

    def test_dual_hop_denylist_enforced(self) -> None:
        denylist = self.data["dual_hop_denylist"]
        self.assertEqual(set(denylist["blocked_pci_ids"]), DENIED_STORAGE_IDS)
        self.assertEqual(set(denylist["blocked_pools"]), {"rpool"})
        self.assertEqual(set(denylist["blocked_mounts"]), {"/boot"})
        self.assertEqual(denylist["hops_enforced"], ["L0ToL1", "L1ToL2"])
        self.assertTrue(denylist["denied_even_with_opt_in"])
        self.assertEqual(set(denylist["opt_in_allowlist_pci_ids"]), OPT_IN_IDS)
        self.assertTrue(denylist["usb_requires_explicit_opt_in"])

    def test_hardware_passthrough_honestly_blocked(self) -> None:
        hw = self.data["physical_multihop_passthrough"]
        for key in (
            "rtx_4090_10de_2684_l0_l1_l2",
            "amd_raphael_1002_13c0_l0_l1_l2",
            "rtl9210_0bda_9210_l0_l1_l2",
            "usb_controller_l0_l1_l2",
        ):
            self.assertIn(key, hw)
            self.assertEqual(hw[key]["status"], "hardware_blocked")
            self.assertTrue(hw[key]["note"])

    def test_host_model_and_formal_gates_recorded(self) -> None:
        gates = self.data["verification"]
        self.assertEqual(gates["host_unit_tests"]["status"], "passed")
        self.assertEqual(gates["host_unit_tests"]["failed"], 0)
        self.assertGreater(gates["host_unit_tests"]["passed"], 0)

        self.assertEqual(gates["verus"]["status"], "passed")
        self.assertEqual(gates["verus"]["errors"], 0)
        self.assertGreater(gates["verus"]["verified"], 0)
        self.assertTrue(gates["verus"]["standalone_main"])
        self.assertEqual(gates["verus"]["escapes"], 0)

        self.assertEqual(gates["kani"]["status"], "passed")
        self.assertEqual(gates["kani"]["assumes"], 0)
        self.assertGreater(gates["kani"]["harnesses"], 0)

        self.assertEqual(gates["loom"]["status"], "passed")
        self.assertEqual(gates["miri"]["status"], "passed")

    def test_sanitized_zero_secrets_or_serials(self) -> None:
        for ch in FORBIDDEN_CHARS:
            self.assertNotIn(ch, self.raw)

        def walk_keys(obj: object) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    self.assertNotIn(k.lower(), FORBIDDEN_SERIAL_KEYS)
                    walk_keys(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk_keys(item)

        walk_keys(self.data)
        self.assertIsNone(re.search(r"S[0-9A-Z]{13,}", self.raw))
        self.assertIsNone(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", self.raw))


if __name__ == "__main__":
    unittest.main()
