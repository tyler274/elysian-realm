#!/usr/bin/env python3
"""Unit tests for scripts/check-proof-drift.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check-proof-drift.py"
SPEC = importlib.util.spec_from_file_location("check_proof_drift", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


class ProofDriftTests(unittest.TestCase):
    def _build_valid_tree(self, root: Path) -> Path:
        write(
            root,
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/core/demo"]\nexclude = []\n',
        )
        write(root, "crates/core/demo/Cargo.toml", '[package]\nname = "demo"\n')
        write(
            root,
            "crates/core/demo/src/lib.rs",
            """
pub const PAGE_SIZE: usize = 0x1000;
pub const SHIFTED: u32 = 1 << 4;
pub struct RingState {
    pub head: usize,
}
pub fn push_item(r: &mut RingState) -> usize {
    r.head
}
""",
        )
        write(
            root,
            "formal/verus/demo_invariants.rs",
            """
pub spec const PAGE_SIZE: usize = 4096;
pub const SHIFTED: u32 = 16;
fn main() {}
""",
        )
        write(
            root,
            "formal/lean/Demo.lean",
            """
def PAGE_SIZE : Nat := 4096
theorem trivial_ok : True := by trivial
""",
        )
        return write(
            root,
            "formal/proof-manifest.toml",
            """
[ratchet]
max_unbound_proofs = 0
max_orphan_crates = 0

[[entry]]
proof = "formal/verus/demo_invariants.rs"
targets = ["crates/core/demo/src/lib.rs"]
symbols = ["RingState", "push_item"]
constants = { PAGE_SIZE = 4096, SHIFTED = 16 }
binding = "model-bound"

[[entry]]
proof = "formal/lean/Demo.lean"
targets = ["crates/core/demo/src/lib.rs"]
symbols = ["push_item"]
constants = { PAGE_SIZE = 4096 }
binding = "extracted"
""",
        )

    def test_valid_manifest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 2)
            self.assertEqual(stats["symbols_checked"], 3)
            self.assertEqual(stats["constants_checked"], 3)

    def test_uncovered_proof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/extra.rs", "fn main() {}\n")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("uncovered proof file" in e for e in errors))

    def test_stale_manifest_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            (root / "formal/lean/Demo.lean").unlink()
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("stale manifest entry" in e for e in errors))

    def test_missing_symbol_or_comment_only_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/src/lib.rs",
                "// pub fn push_item() {}\npub const PAGE_SIZE: usize = 4096;\npub const SHIFTED: u32 = 16;\npub struct RingState;\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("symbol 'push_item'" in e for e in errors))

    def test_constant_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "crates/core/demo/src/lib.rs",
                "pub const PAGE_SIZE: usize = 8192;\npub const SHIFTED: u32 = 16;\npub struct RingState;\npub fn push_item() {}\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("PAGE_SIZE" in e and "drift" in e for e in errors))

    def test_invalid_binding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            txt = manifest.read_text(encoding="utf-8").replace('binding = "extracted"', 'binding = "bogus"')
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("invalid binding" in e for e in errors))

    def test_orphan_crate_ratchet_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "crates/orphan/Cargo.toml", '[package]\nname = "orphan"\n')
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("orphan crate count" in e for e in errors))

    def test_unbound_ratchet_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/unb.rs", "fn main() {}\n")
            txt = manifest.read_text(encoding="utf-8") + (
                '\n[[entry]]\nproof = "formal/verus/unb.rs"\ntargets = []\n'
                'symbols = []\nbinding = "model-bound"\n'
            )
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("unbound proof count" in e for e in errors))

    def test_duplicate_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            txt = manifest.read_text(encoding="utf-8") + (
                '\n[[entry]]\nproof = "formal/verus/demo_invariants.rs"\n'
                'targets = ["crates/core/demo/src/lib.rs"]\nsymbols = []\nbinding = "direct"\n'
            )
            manifest.write_text(txt, encoding="utf-8")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("duplicate manifest entry" in e for e in errors))

    def test_dropin_manifest_valid_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/dropin_inv.rs", "pub spec const X_LIM: u32 = 7;\nfn main() {}\n")
            write(
                root,
                "crates/core/demo/src/dropin.rs",
                "pub const X_LIM: u32 = 7;\npub fn check_dropin() {}\n",
            )
            write(
                root,
                "formal/proof-manifest.d/10-dropin.toml",
                """
[[entry]]
proof = "formal/verus/dropin_inv.rs"
targets = ["crates/core/demo/src/dropin.rs"]
symbols = ["check_dropin"]
constants = { X_LIM = 7 }
binding = "model-bound"
""",
            )
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 3)
            self.assertEqual(stats["manifest_entries"], 3)
            self.assertEqual(stats["symbols_checked"], 4)
            self.assertEqual(stats["constants_checked"], 4)

    def test_dropin_duplicate_proof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "formal/proof-manifest.d/dup.toml",
                """
[[entry]]
proof = "formal/verus/demo_invariants.rs"
targets = ["crates/core/demo/src/lib.rs"]
symbols = []
binding = "model-bound"
""",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("duplicate manifest entry" in e and "dup.toml" in e for e in errors))

    def test_dropin_ratchet_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(
                root,
                "formal/proof-manifest.d/bad-ratchet.toml",
                "[ratchet]\nmax_unbound_proofs = 99\n",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("[ratchet]" in e and "bad-ratchet.toml" in e for e in errors))

    def test_dropin_invalid_toml_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/proof-manifest.d/broken.toml", "[[entry]\nbad =\n")
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("invalid TOML" in e and "broken.toml" in e for e in errors))

    def test_dropin_symbol_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "formal/verus/drift.rs", "fn main() {}\n")
            write(
                root,
                "formal/proof-manifest.d/drift.toml",
                """
[[entry]]
proof = "formal/verus/drift.rs"
targets = ["crates/core/demo/src/lib.rs"]
symbols = ["nonexistent_fn"]
binding = "model-bound"
""",
            )
            errors, _ = MOD.check_manifest(root, manifest)
            self.assertTrue(any("nonexistent_fn" in e for e in errors))

    def test_colocated_manifest_and_xtask_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._build_valid_tree(root)
            write(root, "crates/coloc/Cargo.toml", '[package]\nname = "coloc"\nversion = "0.1.0"\n')
            write(root, "crates/coloc/src/lib.rs", "pub const CAP: usize = 64;\npub fn run_coloc() {}\n")
            write(root, "crates/coloc/proofs/verus/coloc_inv.rs", "pub spec const CAP: usize = 64;\nproof fn ok() {}\n")
            write(
                root,
                "crates/coloc/proofs/manifest.toml",
                """
[[entry]]
proof = "crates/coloc/proofs/verus/coloc_inv.rs"
targets = ["crates/coloc/src/lib.rs"]
symbols = ["run_coloc"]
constants = { CAP = 64 }
binding = "model-bound"
""",
            )
            write(root, "crates/xtask/proofs/verus/ignored.rs", "proof fn ignored() {}\n")
            write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/core/demo", "crates/coloc", "crates/xtask"]\n',
            )
            errors, stats = MOD.check_manifest(root, manifest)
            self.assertEqual(errors, [])
            self.assertEqual(stats["proofs_on_disk"], 3)
            self.assertEqual(stats["manifest_entries"], 3)


if __name__ == "__main__":
    unittest.main()
