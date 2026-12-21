#!/usr/bin/env python3
"""Validate citations, DOI/waiver metadata, LaTeX safety, and Elysia branding.

Checks:
  1. `docs/references/references.bib` parses with zero duplicate keys and every
     entry carries either a non-empty `doi` or an explicit `doi_waiver` in
     `docs/references/excerpts.toml`.
  2. Every `excerpt` entry references a valid BibTeX key and records `license`,
     `attribution`, and an original concise `summary`.
  3. Every `{{cite:KEY}}` in `docs/book/src/**/*.md` and `\\cite{KEY}` in
     `docs/papers/**/*.tex` resolves to `references.bib`.
  4. Zero `--shell-escape`, `\\write18`, or `\\immediate\\write18` directives
     appear in `docs/papers/**/*.tex`.
  5. Zero legacy `Moss` brand references appear in `docs/book/` or `docs/papers/`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import importlib.util

_SPEC = importlib.util.spec_from_file_location("mdbook_cite", HERE / "mdbook-cite.py")
assert _SPEC and _SPEC.loader
mdbook_cite = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mdbook_cite)

TEX_CITE_RE = re.compile(r"\\cite[a-zA-Z]*\{([^}]+)\}")
FORBIDDEN_TEX_RE = re.compile(r"(\\write18|--shell-escape|-shell-escape|\\openout\s*\d+\s*=\s*\|)")
LEGACY_BRAND_RE = re.compile(r"\bMoss(?:-RT|-ZFS)?\b")


def validate_repo(root: Path) -> list[str]:
    errors: list[str] = []
    refs_dir = root / "docs" / "references"
    bib_path = refs_dir / "references.bib"
    exc_path = refs_dir / "excerpts.toml"

    if not bib_path.is_file():
        return [f"missing bibliography: {bib_path}"]
    if not exc_path.is_file():
        return [f"missing excerpts registry: {exc_path}"]

    try:
        bib = mdbook_cite.parse_bib(bib_path)
    except ValueError as exc:
        return [str(exc)]
    try:
        excerpts = mdbook_cite.parse_excerpts(exc_path)
    except ValueError as exc:
        return [str(exc)]

    # Check excerpts integrity and DOI/waiver coverage.
    for key, ex in sorted(excerpts.items()):
        if key not in bib:
            errors.append(f"excerpts.toml references unknown bib_key: {key}")
        for required_field in ("attribution", "license", "summary"):
            if not str(ex.get(required_field, "")).strip():
                errors.append(f"excerpts.toml entry {key} missing {required_field}")
        word_count = len(str(ex.get("summary", "")).split())
        if word_count > 60:
            errors.append(f"excerpts.toml entry {key} summary too long ({word_count} words > 60)")

    for key, fields in sorted(bib.items()):
        ex = excerpts.get(key, {})
        doi = fields.get("doi", "").strip()
        waiver = str(ex.get("doi_waiver", "")).strip()
        if not doi and not waiver:
            errors.append(f"BibTeX entry {key} missing mandatory doi (and no doi_waiver in excerpts.toml)")
        if doi and not re.match(r"^10\.\d{4,9}/\S+$", doi):
            errors.append(f"BibTeX entry {key} has malformed DOI: {doi!r}")

    # Check book Markdown citations and branding.
    book_src = root / "docs" / "book" / "src"
    if book_src.is_dir():
        for md in sorted(book_src.rglob("*.md")):
            text = md.read_text(encoding="utf-8")
            rel = md.relative_to(root)
            for m in mdbook_cite.CITE_RE.finditer(text):
                if m.group(1) not in bib:
                    errors.append(f"{rel}: unknown citation key {{{{cite:{m.group(1)}}}}}")
            # colophon.md intentionally explains the historical lineage pun
            # ("Eliezer ben Moshe" = "Elysia, son/heir of Moss").
            if md.name != "colophon.md":
                bm = LEGACY_BRAND_RE.search(text)
                if bm:
                    errors.append(f"{rel}: legacy brand token {bm.group(0)!r} found (use Elysia)")

    # Check paper LaTeX citations, shell-escape safety, and branding.
    papers_dir = root / "docs" / "papers"
    if papers_dir.is_dir():
        for tex in sorted(papers_dir.rglob("*.tex")) + sorted(papers_dir.rglob("*.sty")):
            text = tex.read_text(encoding="utf-8")
            rel = tex.relative_to(root)
            fm = FORBIDDEN_TEX_RE.search(text)
            if fm:
                errors.append(f"{rel}: forbidden LaTeX shell-escape directive {fm.group(0)!r}")
            for cm in TEX_CITE_RE.finditer(text):
                for raw_key in cm.group(1).split(","):
                    key = raw_key.strip()
                    if key and key not in bib:
                        errors.append(f"{rel}: unknown LaTeX \\cite key {key!r}")
            bm = LEGACY_BRAND_RE.search(text)
            if bm:
                errors.append(f"{rel}: legacy brand token {bm.group(0)!r} found (use Elysia)")

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate Elysia M12 citations and LaTeX hygiene")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args(argv)
    errors = validate_repo(Path(args.root))
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print("sync-citations: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
