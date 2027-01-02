#!/usr/bin/env python3
"""Unit tests for scripts/verify-ecosystem-matrix.py (DAB-1261)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "verify_ecosystem_matrix",
    ROOT / "scripts" / "verify-ecosystem-matrix.py",
)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class VerifyEcosystemMatrixTests(unittest.TestCase):
    def test_repo_matrix_valid(self) -> None:
        matrix = ROOT / "docs" / "architecture" / "ecosystem-integration-matrix.md"
        errors, counts = MOD.validate_matrix(matrix, ROOT)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(counts["rows"], 14)

    def test_rejects_missing_required_and_bad_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            matrix = root / "matrix.md"
            matrix.write_text(
                "\n".join(
                    [
                        "| Component | Repository / Crate | Verified SHA | Proof Manifest | CI Profile | Self-Host Profile | Status |",
                        "| --- | --- | --- | --- | --- | --- | --- |",
                        "| Elysia | crates/missing | BADSHA | ../escape.toml | BAD PROFILE | ok | UNKNOWN |",
                        "| Elysia | tyler274/Elysia | deadbee | formal/missing.toml | ok | ok | ACTIVE |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors, _ = MOD.validate_matrix(matrix, root)
            joined = "\n".join(errors)
            self.assertIn("missing local repo/crate path", joined)
            self.assertIn("invalid commit SHA", joined)
            self.assertIn("unsafe local proof manifest", joined)
            self.assertIn("invalid CI profile", joined)
            self.assertIn("invalid status", joined)
            self.assertIn("duplicate component", joined)
            self.assertIn("missing local proof manifest", joined)
            self.assertIn("missing required ecosystem component 'PhiLia093'", joined)

    def test_rejects_symlink_escape_traversal_and_stops_at_table_end(self) -> None:
        with tempfile.TemporaryDirectory() as outer_td:
            outer = Path(outer_td)
            root = outer / "repo"
            root.mkdir()
            secret = outer / "outside.toml"
            secret.write_text("x = 1\n", encoding="utf-8")
            (root / "escape.toml").symlink_to(secret)
            crate_dir = root / "crates" / "escaped"
            crate_dir.parent.mkdir(parents=True)
            crate_dir.symlink_to(outer)

            matrix = root / "matrix.md"
            matrix.write_text(
                "\n".join(
                    [
                        "| Component | Repository / Crate | Verified SHA | Proof Manifest | CI Profile | Self-Host Profile | Status |",
                        "| --- | --- | --- | --- | --- | --- | --- |",
                        "| Elysia | ../../etc/passwd | deadbee | escape.toml | ok | ok | ACTIVE |",
                        "| PhiLia093 | crates/escaped | deadbee | external:repo//bad.toml | ok | ok | ACTIVE |",
                        "| ElyLD | . | deadbee | . | ok | ok | ACTIVE |",
                        "",
                        "## Notes Table",
                        "| Key | Value |",
                        "| --- | --- |",
                        "| a | b |",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors, counts = MOD.validate_matrix(matrix, root)
            joined = "\n".join(errors)
            self.assertEqual(counts["rows"], 3)
            self.assertIn("unsafe repo/crate specifier '../../etc/passwd'", joined)
            self.assertIn("unsafe local proof manifest 'escape.toml'", joined)
            self.assertIn("unsafe local path 'crates/escaped'", joined)
            self.assertIn("invalid external proof manifest 'external:repo//bad.toml'", joined)
            self.assertIn("unsafe repo/crate specifier '.'", joined)
            self.assertIn("unsafe local proof manifest '.'", joined)
            self.assertNotIn("expected 7 columns", joined)


if __name__ == "__main__":
    unittest.main()
