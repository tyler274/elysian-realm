"""Unit tests verifying check-repo-ownership.py fails closed at zero legacy cap."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "check-repo-ownership.py"
SPEC = importlib.util.spec_from_file_location("check_repo_ownership", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class RepoOwnershipTests(unittest.TestCase):
    def test_zero_legacy_cap_and_empty_allowlist(self) -> None:
        self.assertEqual(MOD.MAX_LEGACY_KERNEL_CRATES, 0)
        self.assertEqual(MOD.LEGACY_KERNEL_CRATES, frozenset())

    def test_unclassified_kernel_crate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "crates" / "new-kernel-driver"
            fake.mkdir(parents=True)
            (fake / "Cargo.toml").write_text('[package]\nname = "new-kernel-driver"\n')
            errors, stats = MOD.check_ownership(root)
            self.assertTrue(any("unclassified crate" in e for e in errors))
            self.assertEqual(stats["legacy_remaining"], 0)
            self.assertEqual(stats["max_legacy"], 0)

    def test_growing_legacy_allowlist_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "crates" / "rogue-legacy"
            fake.mkdir(parents=True)
            (fake / "Cargo.toml").write_text('[package]\nname = "rogue-legacy"\n')
            errors, _ = MOD.check_ownership(
                root,
                legacy=frozenset({"rogue-legacy"}),
                max_legacy=0,
            )
            self.assertTrue(any("exceeds shrink-only ceiling" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
