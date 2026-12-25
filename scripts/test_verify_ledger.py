#!/usr/bin/env python3
"""Unit tests for scripts/verify-ledger.py (DAB-628)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("verify_ledger", ROOT / "scripts" / "verify-ledger.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class VerifyLedgerTests(unittest.TestCase):
    def test_repo_ledger_valid(self) -> None:
        ledger = ROOT / "docs" / "ledger" / "waves-1-20-closure.md"
        errors, counts = MOD.validate_ledger(ledger, ROOT)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(counts["rows"], 30)

    def test_valid_synthetic_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proof = root / "formal" / "verus" / "sample.rs"
            proof.parent.mkdir(parents=True)
            proof.write_text("fn main() {}\n", encoding="utf-8")
            ledger = root / "ledger.md"
            ledger.write_text(
                "\n".join(
                    [
                        "| Wave | Linear | Repo | PR | Commit | Proof Path | Status |",
                        "| --- | --- | --- | --- | --- | --- | --- |",
                        "| W1 | DAB-100 | elysian-realm | #1 | deadbee | formal/verus/sample.rs | CLOSED |",
                        "| W2 | DAB-101 | Elysia | #2 | cafebabe | external:Elysia/formal/p.toml | PARTIAL |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors, counts = MOD.validate_ledger(ledger, root)
            self.assertEqual(errors, [])
            self.assertEqual(counts["rows"], 2)
            self.assertEqual(counts["CLOSED"], 1)
            self.assertEqual(counts["PARTIAL"], 1)

    def test_rejects_bad_sha_status_and_missing_proof(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "ledger.md"
            ledger.write_text(
                "\n".join(
                    [
                        "| Wave | Linear | Repo | PR | Commit | Proof Path | Status |",
                        "| --- | --- | --- | --- | --- | --- | --- |",
                        "| W1 | DAB-NNN | elysian-realm | #1 | NOTHEX | formal/missing.rs | DONE |",
                        "| W1 | DAB-100 | elysian-realm | #1 | deadbee | ../escape.rs | CLOSED |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors, _ = MOD.validate_ledger(ledger, root)
            joined = "\n".join(errors)
            self.assertIn("invalid Linear ID", joined)
            self.assertIn("invalid commit SHA", joined)
            self.assertIn("invalid status", joined)
            self.assertIn("missing local proof path", joined)
            self.assertIn("unsafe local proof path", joined)
            self.assertIn("duplicate (repo, pr)", joined)


if __name__ == "__main__":
    unittest.main()
