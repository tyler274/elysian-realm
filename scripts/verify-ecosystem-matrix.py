#!/usr/bin/env python3
"""Offline validator for docs/architecture/ecosystem-integration-matrix.md (DAB-1261)."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ALLOWED_STATUSES = frozenset({"ACTIVE", "IN-FLIGHT", "HW-BLOCKED", "DEFERRED"})
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
REQUIRED_COMPONENTS = frozenset(
    {
        "Elysia",
        "PhiLia093",
        "ElyLD",
        "ElyMalloc",
        "irontomb",
        "elygit",
        "calibre-voicebox",
        "hsr_by_brando",
        "ElysianFields",
        "elysian-studio",
        "DabneyMoeWebsite",
        "Skydive",
        "Zed",
        "ungate",
    }
)
HEADER_COLS = [
    "Component",
    "Repository / Crate",
    "Verified SHA",
    "Proof Manifest",
    "CI Profile",
    "Self-Host Profile",
    "Status",
]


def _split_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _is_valid_external_path(ext_body: str) -> bool:
    if not ext_body or "\\" in ext_body or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in ext_body):
        return False
    parts = ext_body.split("/")
    if len(parts) < 2:
        return False
    return all(part and part not in (".", "..") for part in parts)


def _is_safe_local_path(repo_root: Path, raw_path: str) -> tuple[bool, bool]:
    """Return (is_safe_within_root, exists_on_disk)."""
    if not raw_path or "\\" in raw_path or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw_path):
        return (False, False)
    rel = Path(raw_path)
    if not rel.parts or rel.is_absolute() or ".." in rel.parts:
        return (False, False)
    root_resolved = repo_root.resolve()
    candidate = repo_root / rel
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root_resolved):
        return (False, False)
    return (True, candidate.exists())


def validate_matrix(matrix_path: Path, repo_root: Path) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    counts: dict[str, int] = {s: 0 for s in sorted(ALLOWED_STATUSES)}
    counts["rows"] = 0

    if not matrix_path.is_file():
        return ([f"missing matrix file: {matrix_path}"], counts)

    saw_header = False
    seen_components: set[str] = set()

    for lineno, raw in enumerate(matrix_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            if saw_header:
                break
            continue
        cells = _split_row(stripped)
        if cells == HEADER_COLS:
            saw_header = True
            continue
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            continue
        if not saw_header:
            continue
        if len(cells) != 7:
            errors.append(f"line {lineno}: expected 7 columns, got {len(cells)}")
            continue

        comp, repo_or_crate, sha, proof_manifest, ci_prof, selfhost_prof, status = cells
        counts["rows"] += 1

        if not comp:
            errors.append(f"line {lineno}: empty component name")
        elif comp in seen_components:
            errors.append(f"line {lineno}: duplicate component '{comp}'")
        seen_components.add(comp)

        if not repo_or_crate:
            errors.append(f"line {lineno}: empty repository/crate")
        elif repo_or_crate.startswith("crates/") or repo_or_crate.startswith("nix/"):
            is_safe, exists = _is_safe_local_path(repo_root, repo_or_crate)
            if not is_safe:
                errors.append(f"line {lineno}: unsafe local path '{repo_or_crate}'")
            elif not exists:
                errors.append(f"line {lineno}: missing local repo/crate path '{repo_or_crate}'")
        elif not _is_valid_external_path(repo_or_crate):
            errors.append(f"line {lineno}: unsafe repo/crate specifier '{repo_or_crate}'")

        if not SHA_RE.fullmatch(sha):
            errors.append(f"line {lineno}: invalid commit SHA '{sha}'")

        if proof_manifest == "none":
            pass
        elif proof_manifest.startswith("external:"):
            ext = proof_manifest[len("external:") :]
            if not _is_valid_external_path(ext):
                errors.append(f"line {lineno}: invalid external proof manifest '{proof_manifest}'")
        else:
            is_safe, exists = _is_safe_local_path(repo_root, proof_manifest)
            if not is_safe:
                errors.append(f"line {lineno}: unsafe local proof manifest '{proof_manifest}'")
            elif not exists:
                errors.append(f"line {lineno}: missing local proof manifest '{proof_manifest}'")

        if not PROFILE_RE.fullmatch(ci_prof):
            errors.append(f"line {lineno}: invalid CI profile '{ci_prof}'")
        if not PROFILE_RE.fullmatch(selfhost_prof):
            errors.append(f"line {lineno}: invalid self-host profile '{selfhost_prof}'")
        if status not in ALLOWED_STATUSES:
            errors.append(f"line {lineno}: invalid status '{status}'")
        else:
            counts[status] += 1

    if not saw_header:
        errors.append("missing matrix table header")
    if counts["rows"] == 0:
        errors.append("matrix table contains zero data rows")
    else:
        missing = sorted(REQUIRED_COMPONENTS - seen_components)
        for comp in missing:
            errors.append(f"missing required ecosystem component '{comp}'")

    return (errors, counts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate ecosystem integration matrix")
    default_root = Path(__file__).resolve().parent.parent
    ap.add_argument("--root", default=str(default_root))
    ap.add_argument("--matrix", default="docs/architecture/ecosystem-integration-matrix.md")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    matrix = Path(args.matrix)
    if not matrix.is_absolute():
        matrix = root / matrix

    errors, counts = validate_matrix(matrix, root)
    if errors:
        for err in errors:
            print(f"verify-ecosystem-matrix: ERROR: {err}", file=sys.stderr)
        return 1
    summary = ", ".join(f"{k}={v}" for k, v in counts.items() if v or k == "rows")
    print(f"verify-ecosystem-matrix: OK ({summary})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
