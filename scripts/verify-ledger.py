#!/usr/bin/env python3
"""Offline validator for docs/ledger/waves-1-20-closure.md (DAB-628).

Checks table schema, Linear ticket IDs, git commit SHA format, allowed status
values, uniqueness of (repo, pr), and existence of local proof paths. Pass
--git-check to also verify local elysian-realm commits exist in git history.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

ALLOWED_STATUSES = frozenset({"CLOSED", "PARTIAL", "OPEN", "DEFERRED", "HW-BLOCKED"})
ALLOWED_REPOS = frozenset({"elysian-realm", "Elysia", "PhiLia093", "ElyLD", "ElyMalloc", "irontomb", "nixos"})
WAVE_RE = re.compile(r"^W[1-9][0-9]*$")
LINEAR_RE = re.compile(r"^DAB-[1-9][0-9]*$")
PR_RE = re.compile(r"^#[1-9][0-9]*$")
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
HEADER_COLS = ["Wave", "Linear", "Repo", "PR", "Commit", "Proof Path", "Status"]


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


def validate_ledger(
    ledger_path: Path,
    repo_root: Path,
    *,
    git_check: bool = False,
) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    counts: dict[str, int] = {status: 0 for status in sorted(ALLOWED_STATUSES)}
    counts["rows"] = 0

    if not ledger_path.is_file():
        return ([f"missing ledger file: {ledger_path}"], counts)

    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    saw_header = False
    seen_prs: set[tuple[str, str]] = set()
    local_shas: list[tuple[int, str]] = []

    for lineno, raw in enumerate(lines, start=1):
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

        wave, linear, repo, pr, sha, proof_path, status = cells
        counts["rows"] += 1

        if not WAVE_RE.fullmatch(wave):
            errors.append(f"line {lineno}: invalid wave '{wave}'")
        if not LINEAR_RE.fullmatch(linear):
            errors.append(f"line {lineno}: invalid Linear ID '{linear}'")
        if repo not in ALLOWED_REPOS:
            errors.append(f"line {lineno}: invalid repo '{repo}'")
        if not PR_RE.fullmatch(pr):
            errors.append(f"line {lineno}: invalid PR '{pr}'")
        if not SHA_RE.fullmatch(sha):
            errors.append(f"line {lineno}: invalid commit SHA '{sha}'")
        if status not in ALLOWED_STATUSES:
            errors.append(f"line {lineno}: invalid status '{status}'")
        else:
            counts[status] += 1

        key = (repo, pr)
        if key in seen_prs:
            errors.append(f"line {lineno}: duplicate (repo, pr) entry {repo}{pr}")
        seen_prs.add(key)

        if proof_path == "none":
            pass
        elif proof_path.startswith("external:"):
            ext_body = proof_path[len("external:") :]
            if not _is_valid_external_path(ext_body):
                errors.append(f"line {lineno}: invalid external proof path '{proof_path}'")
        else:
            is_safe, exists = _is_safe_local_path(repo_root, proof_path)
            if not is_safe:
                errors.append(f"line {lineno}: unsafe local proof path '{proof_path}'")
            elif not exists:
                errors.append(f"line {lineno}: missing local proof path '{proof_path}'")

        if repo == "elysian-realm" and SHA_RE.fullmatch(sha):
            local_shas.append((lineno, sha))

    if not saw_header:
        errors.append("missing ledger table header")
    if counts["rows"] == 0:
        errors.append("ledger table contains zero data rows")

    if git_check:
        for lineno, sha in local_shas:
            res = subprocess.run(
                ["git", "-C", str(repo_root), "cat-file", "-e", f"{sha}^{{commit}}"],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                errors.append(f"line {lineno}: commit {sha} not found in local git history")

    return (errors, counts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate Waves 1-20 closure ledger")
    default_root = Path(__file__).resolve().parent.parent
    ap.add_argument("--root", default=str(default_root))
    ap.add_argument("--ledger", default="docs/ledger/waves-1-20-closure.md")
    ap.add_argument("--git-check", action="store_true", help="Verify local commits via git cat-file")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    ledger = Path(args.ledger)
    if not ledger.is_absolute():
        ledger = root / ledger

    errors, counts = validate_ledger(ledger, root, git_check=args.git_check)
    if errors:
        for err in errors:
            print(f"verify-ledger: ERROR: {err}", file=sys.stderr)
        return 1
    summary = ", ".join(f"{k}={v}" for k, v in counts.items() if v or k == "rows")
    print(f"verify-ledger: OK ({summary})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
