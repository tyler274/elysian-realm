"""Offline unit tests for elynix_eval_diff."""

from __future__ import annotations

import unittest

import elynix_eval_diff as diff


class EvalDiffOracleTests(unittest.TestCase):
    def test_case_catalog_has_at_least_25_unique_entries(self) -> None:
        self.assertGreaterEqual(len(diff.CASES), 25)
        names = [name for name, _ in diff.CASES]
        self.assertEqual(len(names), len(set(names)))
        for name, expr in diff.CASES:
            self.assertTrue(name.strip())
            self.assertTrue(expr.strip())

    def test_json_strict_equal_distinguishes_bool_and_int(self) -> None:
        self.assertFalse(diff.json_strict_equal(True, 1))
        self.assertFalse(diff.json_strict_equal(False, 0))
        self.assertFalse(diff.json_strict_equal(1, 1.0))
        self.assertTrue(diff.json_strict_equal({"a": [1, True, None]}, {"a": [1, True, None]}))
        self.assertFalse(diff.json_strict_equal({"a": [1, True]}, {"a": [1, 1]}))

    def test_json_strict_equal_rejects_nan(self) -> None:
        self.assertFalse(diff.json_strict_equal(float("nan"), float("nan")))


if __name__ == "__main__":
    unittest.main()
