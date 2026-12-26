#!/usr/bin/env python3
"""Artifact verification tests for arXiv preprints P1-P8 (DAB-592)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PAPERS_DIR = REPO_ROOT / "docs" / "papers"
MANIFEST_PATH = PAPERS_DIR / "preprints-p1-p8-manifest.json"
PACKAGER = PAPERS_DIR / "arxiv-package.sh"
STY_PATH = PAPERS_DIR / "elysia-paper.sty"
BIB_PATH = REPO_ROOT / "docs" / "references" / "references.bib"
FORBIDDEN_TEX_RE = re.compile(
    r"(\\write18|--shell-escape|-shell-escape|\\openout\s*[0-9]+\s*=\s*\|)"
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestArxivPreprintsP1P8(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        bib_text = BIB_PATH.read_text(encoding="utf-8")
        cls.bib_keys = set(re.findall(r"@[A-Za-z]+\s*\{\s*([^,\s]+)\s*,", bib_text))

    def test_manifest_schema_and_shared_inputs(self) -> None:
        self.assertEqual(self.manifest["schema"], "elysian-arxiv-preprints-manifest/v1")
        self.assertEqual(self.manifest["paper_count"], 8)
        self.assertEqual(len(self.manifest["papers"]), 8)
        self.assertEqual(
            self.manifest["shared_style"]["sha256"],
            sha256_file(STY_PATH),
        )
        self.assertEqual(
            self.manifest["bibliography"]["sha256"],
            sha256_file(BIB_PATH),
        )
        self.assertEqual(
            self.manifest["bibliography"]["entry_count"],
            len(self.bib_keys),
        )
        self.assertTrue(self.manifest["reproducibility"]["shell_escape_free"])
        self.assertTrue(self.manifest["reproducibility"]["double_pack_verified"])

    def test_all_eight_papers_structure_hygiene_and_citations(self) -> None:
        expected_ids = [f"P{i}" for i in range(1, 9)]
        actual_ids = [p["id"] for p in self.manifest["papers"]]
        self.assertEqual(actual_ids, expected_ids)

        for entry in self.manifest["papers"]:
            tex_path = REPO_ROOT / entry["main_tex"]
            self.assertTrue(tex_path.is_file(), entry["main_tex"])
            self.assertEqual(entry["main_tex_sha256"], sha256_file(tex_path))
            self.assertEqual(entry["main_tex_bytes"], tex_path.stat().st_size)

            txt = tex_path.read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_TEX_RE.search(txt), entry["id"])
            self.assertIn("\\begin{document}", txt)
            self.assertIn("\\end{document}", txt)
            self.assertIn("\\begin{abstract}", txt)
            self.assertIn("\\end{abstract}", txt)

            begins = re.findall(r"\\begin\{([^}]+)\}", txt)
            ends = re.findall(r"\\end\{([^}]+)\}", txt)
            self.assertEqual(sorted(begins), sorted(ends), f"unbalanced env in {entry['id']}")

            for key in entry["citation_keys"]:
                self.assertIn(key, self.bib_keys, f"{entry['id']} unresolved {key}")

    def test_deterministic_double_packaging_matches_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w92e-arxiv-") as td:
            out1 = Path(td) / "run1"
            out2 = Path(td) / "run2"
            out1.mkdir()
            out2.mkdir()
            for entry in self.manifest["papers"]:
                paper_dir = REPO_ROOT / entry["dir"]
                tgz1 = out1 / f"{paper_dir.name}.tar.gz"
                tgz2 = out2 / f"{paper_dir.name}.tar.gz"
                r1 = subprocess.run(
                    ["bash", str(PACKAGER), str(paper_dir), str(tgz1)],
                    capture_output=True,
                    text=True,
                    shell=False,
                    check=True,
                )
                r2 = subprocess.run(
                    ["bash", str(PACKAGER), str(paper_dir), str(tgz2)],
                    capture_output=True,
                    text=True,
                    shell=False,
                    check=True,
                )
                h1 = r1.stdout.strip().split()[0]
                h2 = r2.stdout.strip().split()[0]
                self.assertEqual(h1, h2, f"non-deterministic tarball for {entry['id']}")
                self.assertEqual(h1, entry["tarball_sha256"], f"hash drift for {entry['id']}")
                self.assertEqual(tgz1.stat().st_size, entry["tarball_bytes"])


if __name__ == "__main__":
    unittest.main()
