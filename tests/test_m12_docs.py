#!/usr/bin/env python3
"""Unit tests for M12 Elysia book, citation tooltips, papers, and sync scripts."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mdbook_cite = _load_script("mdbook_cite", "scripts/mdbook-cite.py")
sync_citations = _load_script("sync_citations", "scripts/sync-citations.py")
sync_metrics = _load_script("sync_metrics", "scripts/sync-metrics.py")


class M12DocsTests(unittest.TestCase):
    def test_indexed_chapters_present(self) -> None:
        book_src = ROOT / "docs" / "book" / "src"
        summary = (book_src / "SUMMARY.md").read_text(encoding="utf-8")
        # 64 numbered chapters are indexed in SUMMARY.md (ch01..ch62, ch66,
        # plus ch14-hardware-matrix.md).
        indexed_chapters = re.findall(r"\((ch\d+-[^)]+\.md)\)", summary)
        self.assertEqual(len(indexed_chapters), 64)
        for name in indexed_chapters:
            self.assertTrue((book_src / name).is_file(), f"missing {name}")
        self.assertIn("ch36-post-cross-pollination-zen5-report.md", indexed_chapters)
        self.assertIn("ch37-nested-subhost-and-cutover-lab.md", indexed_chapters)
        self.assertIn("ch38-irontomb-elygit-dogfood.md", indexed_chapters)
        self.assertIn("ch39-flake-consolidation-and-nfs-rdma.md", indexed_chapters)
        self.assertIn("ch40-hotswap-fpga-and-uutils.md", indexed_chapters)
        self.assertIn("ch41-fpga-fabric-and-rust-eda.md", indexed_chapters)
        self.assertIn("ch42-gpu-pnr-sta-and-sim.md", indexed_chapters)
        self.assertIn("ch43-multi-vendor-fpga-and-zed-studio.md", indexed_chapters)
        self.assertIn("ch44-fpga-mcp-hwdbg-and-corpus.md", indexed_chapters)
        self.assertIn("ch45-cuda-vulkan-v2-and-dark-api.md", indexed_chapters)
        self.assertIn("ch46-live-nested-svm-validation.md", indexed_chapters)
        self.assertIn("ch47-sass-binary-translation-and-cuda-parity.md", indexed_chapters)
        self.assertIn("ch48-dual-elysia-bare-metal-lab.md", indexed_chapters)
        self.assertIn("ch49-selfhosted-l1-ci-and-cutover-readiness.md", indexed_chapters)
        self.assertIn("ch50-workstation-gaming-audio-and-hardening.md", indexed_chapters)
        self.assertIn("ch51-pure-rust-pipewire-and-jack-audio.md", indexed_chapters)
        self.assertIn("ch52-dropin-pipewire-abi-and-oracle.md", indexed_chapters)
        self.assertIn("ch53-native-windows-dx12-compat-and-oracle.md", indexed_chapters)
        self.assertIn("ch54-clean-room-rust-vgsp-gpu-sharing.md", indexed_chapters)
        self.assertIn("ch55-turnkey-nested-dev-environment.md", indexed_chapters)
        self.assertIn("ch56-pure-rust-vmm-parity-and-audit.md", indexed_chapters)
        self.assertIn("ch57-typed-elynix-frontends-and-lsp.md", indexed_chapters)
        self.assertIn("ch58-pure-rust-systemd-stack.md", indexed_chapters)
        self.assertIn(
            "ch59-zero-libc-direct-syscalls-and-cross-os-oracles.md", indexed_chapters
        )
        self.assertIn(
            "ch60-rattle-antt-and-formal-machine-models.md", indexed_chapters
        )
        self.assertIn(
            "ch61-riscv64-parity-and-simpipe-oracle.md", indexed_chapters
        )
        self.assertIn("ch62-l1-dev-env-optimization.md", indexed_chapters)
        self.assertLess(
            indexed_chapters.index("ch39-flake-consolidation-and-nfs-rdma.md"),
            indexed_chapters.index("ch40-hotswap-fpga-and-uutils.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch40-hotswap-fpga-and-uutils.md"),
            indexed_chapters.index("ch41-fpga-fabric-and-rust-eda.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch41-fpga-fabric-and-rust-eda.md"),
            indexed_chapters.index("ch42-gpu-pnr-sta-and-sim.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch42-gpu-pnr-sta-and-sim.md"),
            indexed_chapters.index("ch43-multi-vendor-fpga-and-zed-studio.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch43-multi-vendor-fpga-and-zed-studio.md"),
            indexed_chapters.index("ch44-fpga-mcp-hwdbg-and-corpus.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch44-fpga-mcp-hwdbg-and-corpus.md"),
            indexed_chapters.index("ch45-cuda-vulkan-v2-and-dark-api.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch45-cuda-vulkan-v2-and-dark-api.md"),
            indexed_chapters.index("ch46-live-nested-svm-validation.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch46-live-nested-svm-validation.md"),
            indexed_chapters.index("ch47-sass-binary-translation-and-cuda-parity.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch47-sass-binary-translation-and-cuda-parity.md"),
            indexed_chapters.index("ch48-dual-elysia-bare-metal-lab.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch48-dual-elysia-bare-metal-lab.md"),
            indexed_chapters.index("ch49-selfhosted-l1-ci-and-cutover-readiness.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch49-selfhosted-l1-ci-and-cutover-readiness.md"),
            indexed_chapters.index("ch50-workstation-gaming-audio-and-hardening.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch50-workstation-gaming-audio-and-hardening.md"),
            indexed_chapters.index("ch51-pure-rust-pipewire-and-jack-audio.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch51-pure-rust-pipewire-and-jack-audio.md"),
            indexed_chapters.index("ch52-dropin-pipewire-abi-and-oracle.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch52-dropin-pipewire-abi-and-oracle.md"),
            indexed_chapters.index("ch53-native-windows-dx12-compat-and-oracle.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch53-native-windows-dx12-compat-and-oracle.md"),
            indexed_chapters.index("ch54-clean-room-rust-vgsp-gpu-sharing.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch54-clean-room-rust-vgsp-gpu-sharing.md"),
            indexed_chapters.index("ch55-turnkey-nested-dev-environment.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch55-turnkey-nested-dev-environment.md"),
            indexed_chapters.index("ch56-pure-rust-vmm-parity-and-audit.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch56-pure-rust-vmm-parity-and-audit.md"),
            indexed_chapters.index("ch57-typed-elynix-frontends-and-lsp.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch57-typed-elynix-frontends-and-lsp.md"),
            indexed_chapters.index("ch58-pure-rust-systemd-stack.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch58-pure-rust-systemd-stack.md"),
            indexed_chapters.index("ch59-zero-libc-direct-syscalls-and-cross-os-oracles.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch59-zero-libc-direct-syscalls-and-cross-os-oracles.md"),
            indexed_chapters.index("ch60-rattle-antt-and-formal-machine-models.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch60-rattle-antt-and-formal-machine-models.md"),
            indexed_chapters.index("ch61-riscv64-parity-and-simpipe-oracle.md"),
        )
        self.assertLess(
            indexed_chapters.index("ch61-riscv64-parity-and-simpipe-oracle.md"),
            indexed_chapters.index("ch62-l1-dev-env-optimization.md"),
        )
        guide = ROOT / "docs" / "guides" / "nested-dev-environment.md"
        self.assertTrue(guide.is_file())
        guide_text = guide.read_text(encoding="utf-8")
        for token in (
            "inputs.elysian-realm.nixosModules.elysianDevEnv",
            "elysian-dev-env keygen",
            "144d:a80a",
            "144d:a80c",
            "rpool",
            "/boot",
            "moe.dabney.elysian.subhost.manage",
        ):
            self.assertIn(token, guide_text, token)
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m46-vmm-parity-zen5.md").is_file())
        self.assertTrue((ROOT / "docs" / "security" / "m51-riscv64-and-simpipe-oracle-audit.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m51-riscv64-simpipe-and-qemu.md").is_file())
        self.assertTrue((ROOT / "docs" / "security" / "m46-vmm-parity-audit.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m48-typed-elynix-eval.md").is_file())
        self.assertTrue((ROOT / "docs" / "security" / "m47-pure-rust-systemd-audit.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m47-rust-systemd-vs-c-systemd.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m40-vgsp-gpu-sharing.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m39-elyos-win-dx12-vs-linux.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m38-pipewire-dropin-vs-upstream.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m37-pipewire-jack-latency.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m36-workstation-latency-report.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m35-l1-ci-and-soak-report.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m34-l0-l1-l2-readiness-scorecard.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m28-nested-zen5-profile.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m23-hotswap-and-uutils-zen5.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m24-m25-fpga-eda-zen5.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m25-m26-pnr-sta-zen5.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m31-cuda-vulkan-v2-bench.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m32-l0-l1-l2-zen5-overhead.md").is_file())
        self.assertTrue((ROOT / "docs" / "benchmarks" / "m33-sass-vs-ptx-vs-native.md").is_file())

    def test_official_book_title_consistent(self) -> None:
        title = "The Design and Implementation of the Elysian Realm Operating System - As I've Written"
        for rel in (
            "docs/book/book.toml",
            "docs/book/README.md",
            "docs/book/src/preface.md",
            "docs/book/src/SUMMARY.md",
            "docs/book/src/ch01-introduction.md",
        ):
            self.assertIn(title, (ROOT / rel).read_text(encoding="utf-8"), rel)

    def test_foreword_is_first_in_summary_and_covers_nomenclature(self) -> None:
        book_src = ROOT / "docs" / "book" / "src"
        summary = (book_src / "SUMMARY.md").read_text(encoding="utf-8")
        self.assertLess(summary.index("foreword.md"), summary.index("preface.md"))
        foreword = (book_src / "foreword.md").read_text(encoding="utf-8")
        for token in (
            "Foreword: Amphoreus, Epoch Cycles, and the Names We Carry",
            "33,550,336",
            "NeiKos496",
            "PhiLia093",
            "Elysian Realm",
            "ElyMalloc",
            "ElyLD",
            "Cyrene",
        ):
            self.assertIn(token, foreword, token)

    def test_colophon_is_last_in_summary_and_credits_eliezer_ben_moshe(self) -> None:
        book_src = ROOT / "docs" / "book" / "src"
        summary_lines = [
            ln.strip()
            for ln in (book_src / "SUMMARY.md").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#") and ln.strip() != "---"
        ]
        self.assertTrue(summary_lines[-1].endswith("(colophon.md)"))
        colophon = (book_src / "colophon.md").read_text(encoding="utf-8")
        self.assertNotIn("Mo" + "ss", colophon)
        for token in (
            "Tyler Port",
            "Eliezer ben Moshe",
            "Eli-ezer",
            "Ely-sia",
            "ben Moshe",
            "Moses",
            "Numbers 13",
            "Western Wall",
            "Jerusalem",
            "TempleOS",
            "Terry A. Davis",
        ):
            self.assertIn(token, colophon, token)

    def test_eight_papers_present(self) -> None:
        papers_dir = ROOT / "docs" / "papers"
        mains = sorted(papers_dir.glob("p*/main.tex"))
        self.assertEqual(len(mains), 8)
        for tex in mains:
            content = tex.read_text(encoding="utf-8")
            self.assertIn(r"\author{Tyler Port}", content)
            self.assertNotIn(r"\write18", content)
            self.assertNotIn("shell-escape", content)

    def test_sync_citations_passes_on_repo(self) -> None:
        self.assertEqual(sync_citations.validate_repo(ROOT), [])

    def test_mdbook_cite_renders_offline_tooltip_and_rejects_unknown(self) -> None:
        refs = ROOT / "docs" / "references"
        payload = mdbook_cite.build_tooltip_payload(
            mdbook_cite.parse_bib(refs / "references.bib"),
            mdbook_cite.parse_excerpts(refs / "excerpts.toml"),
        )
        out, used = mdbook_cite.render_markdown_citations(
            "Verified kernel {{cite:klein2009sel4}}.",
            payload,
        )
        self.assertEqual(used, ["klein2009sel4"])
        self.assertIn('class="elysia-cite"', out)
        self.assertIn('class="elysia-cite-data"', out)
        self.assertIn("10.1145/1629575.1629596", out)
        with self.assertRaises(KeyError):
            mdbook_cite.render_markdown_citations("Bad {{cite:doesnotexist}}.", payload)

    def test_sync_citations_rejects_shell_escape_and_legacy_brand(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "docs" / "references").mkdir(parents=True)
            (tmp / "docs" / "papers" / "pbad").mkdir(parents=True)
            (tmp / "docs" / "book" / "src").mkdir(parents=True)
            (tmp / "docs" / "references" / "references.bib").write_text(
                (ROOT / "docs" / "references" / "references.bib").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tmp / "docs" / "references" / "excerpts.toml").write_text(
                (ROOT / "docs" / "references" / "excerpts.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tmp / "docs" / "papers" / "pbad" / "main.tex").write_text(
                r"\immediate\write18{id} \cite{missing_key}",
                encoding="utf-8",
            )
            (tmp / "docs" / "book" / "src" / "ch01.md").write_text(
                "Legacy " + "Mo" + "ss kernel reference.",
                encoding="utf-8",
            )
            errs = sync_citations.validate_repo(tmp)
            self.assertTrue(any("shell-escape" in e for e in errs))
            self.assertTrue(any("missing_key" in e for e in errs))
            self.assertTrue(any("legacy brand" in e for e in errs))

    def test_sync_metrics_generates_and_checks_cleanly(self) -> None:
        metrics = json.loads((ROOT / "docs" / "references" / "metrics.json").read_text(encoding="utf-8"))
        self.assertEqual(sync_metrics.sync(ROOT, metrics, check=True), [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "docs" / "book" / "src").mkdir(parents=True)
            md = tmp / "docs" / "book" / "src" / "ch17.md"
            md.write_text("Kani: <!-- METRIC:kani_harnesses -->1<!-- /METRIC:kani_harnesses -->", encoding="utf-8")
            self.assertTrue(sync_metrics.sync(tmp, metrics, check=True))
            sync_metrics.sync(tmp, metrics, check=False)
            self.assertEqual(sync_metrics.sync(tmp, metrics, check=True), [])
            self.assertIn(str(metrics["kani_harnesses"]), md.read_text(encoding="utf-8"))

    def test_arxiv_packager_deterministic_and_fail_closed(self) -> None:
        script = ROOT / "docs" / "papers" / "arxiv-package.sh"
        p1 = ROOT / "docs" / "papers" / "p1-tcb-minimization"
        with tempfile.TemporaryDirectory() as td:
            t1 = Path(td) / "p1a.tar.gz"
            t2 = Path(td) / "p1b.tar.gz"
            r1 = subprocess.run(["bash", str(script), str(p1), str(t1)], capture_output=True, text=True, check=True)
            r2 = subprocess.run(["bash", str(script), str(p1), str(t2)], capture_output=True, text=True, check=True)
            self.assertEqual(r1.stdout.split()[0], r2.stdout.split()[0])
            with tarfile.open(t1, "r:gz") as tf:
                self.assertEqual(sorted(tf.getnames()), ["elysia-paper.sty", "main.tex", "references.bib"])

            bad = Path(td) / "pbad"
            bad.mkdir()
            (bad / "main.tex").write_text(r"\write18{echo nope}", encoding="utf-8")
            bad_out = Path(td) / "bad.tar.gz"
            rb = subprocess.run(["bash", str(script), str(bad), str(bad_out)], capture_output=True, text=True)
            self.assertNotEqual(rb.returncode, 0)
            self.assertFalse(bad_out.exists())


if __name__ == "__main__":
    unittest.main()
