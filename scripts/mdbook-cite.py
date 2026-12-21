#!/usr/bin/env python3
"""Offline mdBook preprocessor replacing `{{cite:KEY}}` with hover/focus tooltips.

Supports the mdBook JSON preprocessor protocol (`supports html` and stdin/stdout
transform) plus `--check` for standalone verification. Zero network calls.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any, Mapping

CITE_RE = re.compile(r"\{\{cite:([A-Za-z0-9_.:-]+)\}\}")
BIB_ENTRY_RE = re.compile(r"@([A-Za-z]+)\s*\{\s*([^,\s]+)\s*,", re.MULTILINE)
BIB_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:\{((?:[^{}]|\{[^{}]*\})*)\}|\"([^\"]*)\"|([0-9]+))")


def _clean_tex(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("{", "").replace("}", "")).strip()


def parse_bib(path: Path) -> dict[str, dict[str, str]]:
    """Parse a standard BibTeX file into `{key: {type, fields...}}`."""
    content = path.read_text(encoding="utf-8")
    entries: dict[str, dict[str, str]] = {}
    matches = list(BIB_ENTRY_RE.finditer(content))
    for i, m in enumerate(matches):
        entry_type = m.group(1).lower()
        key = m.group(2).strip()
        if key in entries:
            raise ValueError(f"duplicate BibTeX key: {key}")
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(content)
        body = content[start:end]
        fields: dict[str, str] = {"entry_type": entry_type}
        for fm in BIB_FIELD_RE.finditer(body):
            name = fm.group(1).lower()
            val = fm.group(2) if fm.group(2) is not None else (fm.group(3) if fm.group(3) is not None else fm.group(4))
            fields[name] = _clean_tex(val or "")
        entries[key] = fields
    return entries


def parse_excerpts(path: Path) -> dict[str, dict[str, Any]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for item in data.get("excerpt", []):
        key = str(item.get("bib_key", "")).strip()
        if not key:
            continue
        if key in out:
            raise ValueError(f"duplicate excerpt bib_key: {key}")
        out[key] = dict(item)
    return out


def build_tooltip_payload(
    bib: Mapping[str, Mapping[str, str]],
    excerpts: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, str]]:
    payload: dict[str, dict[str, str]] = {}
    for key, fields in sorted(bib.items()):
        ex = excerpts.get(key, {})
        doi = fields.get("doi") or str(ex.get("doi", ""))
        payload[key] = {
            "key": key,
            "title": fields.get("title", key),
            "author": fields.get("author", ""),
            "year": fields.get("year", ""),
            "venue": fields.get("booktitle") or fields.get("journal") or fields.get("publisher") or fields.get("institution") or "",
            "doi": doi,
            "doi_waiver": str(ex.get("doi_waiver", "")),
            "url": fields.get("url") or (f"https://doi.org/{doi}" if doi else ""),
            "attribution": str(ex.get("attribution", "")),
            "license": str(ex.get("license", "")),
            "summary": str(ex.get("summary", "")),
        }
    return payload


def render_markdown_citations(
    text: str,
    payload: Mapping[str, Mapping[str, str]],
    *,
    strict: bool = True,
) -> tuple[str, list[str]]:
    """Replace `{{cite:KEY}}` markers with accessible inline HTML tooltip triggers."""
    used: list[str] = []
    missing: list[str] = []

    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in payload:
            missing.append(key)
            return match.group(0)
        if key not in used:
            used.append(key)
        meta = payload[key]
        label = f"[{key}]"
        title_attr = html.escape(f"{meta['title']} ({meta['year']})", quote=True)
        return (
            f'<span class="elysia-cite" tabindex="0" role="button" '
            f'aria-label="Citation {html.escape(key, quote=True)}" '
            f'data-cite-key="{html.escape(key, quote=True)}" '
            f'title="{title_attr}">{html.escape(label)}</span>'
        )

    transformed = CITE_RE.sub(repl, text)
    if missing and strict:
        raise KeyError(f"unknown citation key(s): {', '.join(sorted(set(missing)))}")
    if used:
        subset = {k: payload[k] for k in used}
        json_blob = json.dumps(subset, ensure_ascii=True, sort_keys=True).replace("</", "<\\/")
        transformed += f'\n\n<script type="application/json" class="elysia-cite-data">{json_blob}</script>\n'
    return transformed, used


def _transform_chapter(item: dict[str, Any], payload: Mapping[str, Mapping[str, str]]) -> None:
    chapter = item.get("Chapter")
    if not isinstance(chapter, dict):
        return
    content = chapter.get("content", "")
    if isinstance(content, str):
        updated, _used = render_markdown_citations(content, payload, strict=True)
        chapter["content"] = updated
    for sub in chapter.get("sub_items", []):
        if isinstance(sub, dict):
            _transform_chapter(sub, payload)


def _default_refs_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "docs" / "references"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) >= 2 and args[0] == "supports":
        return 0 if args[1] == "html" else 1

    refs_dir = _default_refs_dir()
    bib = parse_bib(refs_dir / "references.bib")
    excerpts = parse_excerpts(refs_dir / "excerpts.toml")
    payload = build_tooltip_payload(bib, excerpts)

    if args and args[0] == "--check":
        print(f"mdbook-cite: loaded {len(payload)} entries from {refs_dir}")
        return 0

    raw = sys.stdin.read()
    _context, book = json.loads(raw)
    # Support both mdBook 0.4 (`sections`) and 0.5 (`items`) payloads cleanly.
    items = book.get("sections") if "sections" in book else book.get("items", [])
    for item in items:
        if isinstance(item, dict):
            _transform_chapter(item, payload)
    sys.stdout.write(json.dumps(book))
    return 0


if __name__ == "__main__":
    sys.exit(main())
