"""Unit tests for ThinkPad P16 Gen 2 and Surface ARM64 hardware oracles."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import elysian_hw_p16_gen2_oracle as p16  # noqa: E402
import elysian_hw_surface_arm64_oracle as surface  # noqa: E402


class TestHwOracles(unittest.TestCase):
    def test_p16_gen2_inventory_plan_selftest(self) -> None:
        inv = p16.cmd_inventory()
        self.assertEqual(inv["schema"], "elysian-hw-p16-gen2-oracle/v1")
        self.assertEqual(inv["sku"], "21FA002TUS")
        self.assertEqual(inv["gate_count"], 8)

        st = p16.cmd_self_test()
        self.assertTrue(st["accounting_ok"])
        self.assertEqual(st["overall"]["verdict"], "pass")
        self.assertEqual(st["summary"]["pass"], 8)

        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "p16.json"
            self.assertEqual(p16.main(["plan", "--out", str(out), "--quiet"]), 2)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(data["accounting_ok"])
            self.assertEqual(data["overall"]["verdict"], "incomplete")
            self.assertEqual(data["summary"]["skipped"], 8)

    def test_surface_arm64_inventory_plan_selftest(self) -> None:
        inv = surface.cmd_inventory(surface.DEFAULT_MODEL)
        self.assertEqual(inv["schema"], "elysian-hw-surface-arm64-oracle/v1")
        self.assertEqual(inv["gate_count"], 6)
        self.assertEqual(inv["surface_model"], "x1e80100-microsoft-denali-oled")
        self.assertEqual(inv["default_dtb"], "qcom/x1e80100-microsoft-denali-oled.dtb")
        self.assertIn("microsoft,denali-oled", inv["compatible"])

        st = surface.cmd_self_test("x1e80100-microsoft-denali-lcd")
        self.assertTrue(st["accounting_ok"])
        self.assertEqual(st["overall"]["verdict"], "pass")
        self.assertEqual(st["summary"]["pass"], 6)
        self.assertEqual(st["surface_model"], "x1e80100-microsoft-denali-lcd")

        plan = surface.cmd_plan(surface.DEFAULT_MODEL)
        self.assertTrue(plan["accounting_ok"])
        self.assertEqual(plan["overall"]["verdict"], "incomplete")
        self.assertEqual(plan["summary"]["skipped"], 6)


if __name__ == "__main__":
    unittest.main()
