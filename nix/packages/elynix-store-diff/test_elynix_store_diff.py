"""Offline unit tests for elynix_store_diff."""

from __future__ import annotations

import unittest

import elynix_store_diff as diff


class StoreDiffOracleTests(unittest.TestCase):
    def test_wire_string_padding_alignment(self) -> None:
        self.assertEqual(diff.nix_wire_string_hex(""), "0000000000000000")
        # "a" -> 8-byte length + 1 byte + 7 zero padding bytes = 16 bytes (32 hex chars).
        self.assertEqual(len(diff.nix_wire_string_hex("a")), 32)
        self.assertTrue(diff.nix_wire_string_hex("a").startswith("010000000000000061"))
        # 8-byte string requires 0 padding bytes.
        self.assertEqual(len(diff.nix_wire_string_hex("12345678")), 32)


if __name__ == "__main__":
    unittest.main()
