#!/usr/bin/env python3
"""Unit tests for elysian-realm scripts/proof-ratchet.py (DAB-1276)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("realm_proof_ratchet", ROOT / "scripts" / "proof-ratchet.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class RealmProofRatchetTests(unittest.TestCase):
    def test_repo_ratchet_passes(self) -> None:
        self.assertEqual(MOD.main(["--root", str(ROOT)]), 0)

    def test_stack_summary_and_regression_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1 = Path(td) / "r1"
            r2 = Path(td) / "r2"
            (r1 / "formal" / "verus").mkdir(parents=True)
            (r1 / "formal" / "proof-manifest.d").mkdir(parents=True)
            (r1 / "formal" / "verus" / "a.rs").write_text("proof fn p() {}\n", encoding="utf-8")
            (r1 / "formal" / "proof-manifest.d" / "a.toml").write_text("[[entry]]\n", encoding="utf-8")
            (r2 / "src").mkdir(parents=True)
            (r2 / "src" / "lib.rs").write_text(
                "#[kani::proof] fn k() {}\nfn l() { loom::model(|| {}); }\n",
                encoding="utf-8",
            )
            summary = MOD.compute_stack_summary({"r1": r1, "r2": r2})
            self.assertEqual(summary["totals"]["verus_proof_fns"], 1)  # type: ignore[index]
            self.assertEqual(summary["totals"]["kani_harnesses"], 1)  # type: ignore[index]
            self.assertEqual(summary["totals"]["loom_tests"], 1)  # type: ignore[index]
            self.assertEqual(summary["totals"]["proof_manifest_d_entries"], 1)  # type: ignore[index]

            ratchet = {
                "verus_proof_fns": 2,
                "kani_harnesses": 1,
                "loom_tests": 1,
                "proof_manifest_d_entries": 2,
                "max_verus_escapes": 0,
                "max_kani_assumes": 0,
            }
            errs = MOD.check_ratchet(MOD.scan_repo(r1), ratchet)
            self.assertTrue(any("verus_proof_fns regressed" in e for e in errs))
            self.assertTrue(any("proof_manifest_d_entries regressed" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
