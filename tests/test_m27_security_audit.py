# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline Purple-Team invariant tests for all M27 FPGA/Studio/HW-dbg crates (DAB-1449)."""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
AUDIT_DOC = REPO_ROOT / "docs" / "security" / "m27-fpga-studio-and-hwdbg-audit.md"

M27_CRATES = (
    "elysian-fpga-db",
    "elysian-fpga-amd",
    "elysian-fpga-lattice-intel",
    "elysian-fpga-emerging",
    "elysian-zed-fpga",
    "elysian-eda-lsp",
    "elysian-eda-view",
    "elysian-fpga-mcp",
    "elysian-probe",
    "elysian-hw-dbg",
)

M27_PROOFS = (
    ("w86a_fpga_amd.rs", "w86a-fpga-amd.toml"),
    ("w86b_fpga_lattice_intel.rs", "w86b-fpga-lattice-intel.toml"),
    ("w86c_fpga_emerging.rs", "w86c-fpga-emerging.toml"),
    ("w86d_zed_fpga_studio.rs", "w86d-zed-fpga-studio.toml"),
    ("w86e_fpga_mcp.rs", "w86e-fpga-mcp.toml"),
    ("w86f_hw_dbg.rs", "w86f-hw-dbg.toml"),
)


class M27SecurityAuditTest(unittest.TestCase):
    def test_all_m27_crates_forbid_unsafe_and_are_no_std(self) -> None:
        unsafe_re = re.compile(r"\bunsafe\s*\{|\bunsafe\s+fn\b|kani::assume\(")
        for crate in M27_CRATES:
            cdir = REPO_ROOT / "crates" / crate
            lib_rs = cdir / "src" / "lib.rs"
            self.assertTrue(lib_rs.is_file(), f"missing {lib_rs}")
            lib_text = lib_rs.read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", lib_text, crate)
            self.assertIn("no_std", lib_text, crate)
            self.assertTrue((cdir / "README.md").is_file(), f"missing README in {crate}")
            for rs in (cdir / "src").rglob("*.rs"):
                txt = rs.read_text(encoding="utf-8")
                self.assertIsNone(unsafe_re.search(txt), f"unsafe/assume hit in {rs}")

    def test_all_m27_verus_proofs_and_manifests(self) -> None:
        escape_re = re.compile(r"\b(admit|assume)\s*\(|external_body")
        for verus_name, manifest_name in M27_PROOFS:
            vpath = REPO_ROOT / "formal" / "verus" / verus_name
            mpath = REPO_ROOT / "formal" / "proof-manifest.d" / manifest_name
            self.assertTrue(vpath.is_file(), f"missing {vpath}")
            self.assertTrue(mpath.is_file(), f"missing {mpath}")
            vtext = vpath.read_text(encoding="utf-8")
            mtext = mpath.read_text(encoding="utf-8")
            self.assertIn("fn main() {}", vtext, verus_name)
            self.assertIsNone(escape_re.search(vtext), f"escape hit in {verus_name}")
            self.assertIn('binding = "model-bound"', mtext, manifest_name)
            self.assertIn(verus_name, mtext, manifest_name)

    def test_audit_doc_completeness_and_hygiene(self) -> None:
        doc = AUDIT_DOC.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", doc)
        self.assertNotIn("\u2013", doc)
        self.assertNotIn("\t", doc)
        for crate in M27_CRATES:
            self.assertIn(crate, doc, f"audit doc missing crate {crate}")
        for verus_name, manifest_name in M27_PROOFS:
            self.assertIn(verus_name, doc)
            self.assertIn(manifest_name, doc)
        self.assertIn("DAB-1449", doc)
        self.assertIn("DAB-1213", doc)
        self.assertIn("M27-1", doc)
        self.assertIn("M27-5", doc)
        self.assertIn("[hardware-blocked]", doc)


if __name__ == "__main__":
    unittest.main()
