#!/usr/bin/env python3
"""Unit tests for cargo-cas-e2e report validation."""

import unittest

import run_e2e as e2e


class CargoCasE2eTests(unittest.TestCase):
    def test_validate_report_pass_and_failures(self) -> None:
        good = {
            "schema": e2e.SCHEMA,
            "all_ok": True,
            "warm_hit_rate": 1.0,
            "outputs_identical": True,
            "poison_rejected": True,
            "mcp_ok": True,
        }
        self.assertEqual(e2e.validate_report(good), [])

        low_hit = dict(good, warm_hit_rate=0.5)
        self.assertTrue(any("warm_hit_rate" in e for e in e2e.validate_report(low_hit)))

        poison = dict(good, poison_rejected=False)
        self.assertTrue(any("poisoned" in e for e in e2e.validate_report(poison)))

        mcp = dict(good, mcp_ok=False)
        self.assertTrue(any("mcp" in e for e in e2e.validate_report(mcp)))


if __name__ == "__main__":
    unittest.main()
