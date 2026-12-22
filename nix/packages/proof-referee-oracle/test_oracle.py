#!/usr/bin/env python3
"""Unit tests for proof-referee-oracle fixtures and helpers."""

import unittest

from oracle import (
    CHALLENGE_NDJSON,
    CYCLIC_DEP_NDJSON,
    MUTATED_STATEMENT_NDJSON,
    make_solution_ndjson,
)


class TestProofRefereeOracleFixtures(unittest.TestCase):
    def test_fixtures_declare_format_3_1_0(self) -> None:
        for doc in (
            CHALLENGE_NDJSON,
            make_solution_ndjson("propext"),
            MUTATED_STATEMENT_NDJSON,
            CYCLIC_DEP_NDJSON,
        ):
            first = doc.splitlines()[0]
            self.assertIn('"3.1.0"', first)

    def test_negative_fixtures_contain_expected_markers(self) -> None:
        self.assertIn("sorryAx", make_solution_ndjson("sorryAx"))
        self.assertIn("evilCustomAxiom", make_solution_ndjson("evilCustomAxiom"))
        self.assertIn("cycle_peer", CYCLIC_DEP_NDJSON)


if __name__ == "__main__":
    unittest.main()
