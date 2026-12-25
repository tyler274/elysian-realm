#!/usr/bin/env python3
"""Unit tests for scripts/verify-redeploy-playbook.py (DAB-1264)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "verify_redeploy_playbook",
    ROOT / "scripts" / "verify-redeploy-playbook.py",
)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class VerifyRedeployPlaybookTests(unittest.TestCase):
    def test_repo_playbook_valid(self) -> None:
        pb = ROOT / "docs" / "architecture" / "selfhost-and-redeploy-playbook.md"
        errors, counts = MOD.validate_playbook(pb, ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(counts["rows"], 16)

    def test_rejects_bad_rows_and_missing_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pb = root / "pb.md"
            pb.write_text(
                "\n".join(
                    [
                        "| Stage | Target | Gate / Check | Artifact / Module | Version / Ref | Rollback | Status |",
                        "| --- | --- | --- | --- | --- | --- | --- |",
                        "| BAD | Cyrene workstation | ok | ../escape | v1 |  | UNKNOWN |",
                        "| 01-preflight | Cyrene workstation | ok | nix/missing.nix | v1 | revert | READY |",
                        "| 01-preflight | Cyrene workstation | ok | none | v1 | revert | READY |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors, _ = MOD.validate_playbook(pb, root)
            joined = "\n".join(errors)
            self.assertIn("invalid stage id", joined)
            self.assertIn("unsafe local artifact", joined)
            self.assertIn("empty rollback step", joined)
            self.assertIn("invalid status", joined)
            self.assertIn("missing local artifact", joined)
            self.assertIn("duplicate stage id", joined)
            self.assertIn("missing required redeploy target 'calibre-voicebox'", joined)


if __name__ == "__main__":
    unittest.main()
