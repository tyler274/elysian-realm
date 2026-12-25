#!/usr/bin/env python3
"""Offline validator for docs/architecture/selfhost-and-redeploy-playbook.md (DAB-1264)."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ALLOWED_STATUSES = frozenset({"READY", "IN-FLIGHT", "HW-BLOCKED"})
STAGE_RE = re.compile(r"^[0-9]{2}-[a-z0-9-]+$")
REQUIRED_TARGETS = frozenset(
    {
        "Cyrene workstation",
        "ThinkPad P16 Gen 2",
        "Surface Pro 11 X1E80100",
        "PhiLia093 Secure Boot",
        "System allocator",
        "Default linker",
        "agents/elysian/* CoW",
        "irontomb + elygit",
        "calibre-voicebox",
        "hsr_by_brando",
        "DabneyMoeWebsite",
    }
)
HEADER_COLS = [
    "Stage",
    "Target",
    "Gate / Check",
    "Artifact / Module",
    "Version / Ref",
    "Rollback",
    "Status",
]


def _split_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def validate_playbook(playbook_path: Path, repo_root: Path) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    counts: dict[str, int] = {s: 0 for s in sorted(ALLOWED_STATUSES)}
    counts["rows"] = 0

    if not playbook_path.is_file():
        return ([f"missing playbook file: {playbook_path}"], counts)

    saw_header = False
    seen_stages: set[str] = set()
    seen_targets: set[str] = set()

    for lineno, raw in enumerate(playbook_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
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

        stage, target, gate, artifact, ver_ref, rollback, status = cells
        counts["rows"] += 1

        if not STAGE_RE.fullmatch(stage):
            errors.append(f"line {lineno}: invalid stage id '{stage}'")
        elif stage in seen_stages:
            errors.append(f"line {lineno}: duplicate stage id '{stage}'")
        seen_stages.add(stage)

        if not target:
            errors.append(f"line {lineno}: empty target")
        seen_targets.add(target)

        if not gate:
            errors.append(f"line {lineno}: empty gate/check")
        if not ver_ref:
            errors.append(f"line {lineno}: empty version/ref")
        if not rollback:
            errors.append(f"line {lineno}: empty rollback step")

        if artifact == "none":
            pass
        elif artifact.startswith("external:"):
            ext = artifact[len("external:") :]
            if "/" not in ext or ".." in ext.split("/"):
                errors.append(f"line {lineno}: invalid external artifact '{artifact}'")
        else:
            rel = Path(artifact)
            if rel.is_absolute() or ".." in rel.parts:
                errors.append(f"line {lineno}: unsafe local artifact '{artifact}'")
            elif not (repo_root / rel).exists():
                errors.append(f"line {lineno}: missing local artifact '{artifact}'")

        if status not in ALLOWED_STATUSES:
            errors.append(f"line {lineno}: invalid status '{status}'")
        else:
            counts[status] += 1

    if not saw_header:
        errors.append("missing playbook table header")
    if counts["rows"] == 0:
        errors.append("playbook table contains zero data rows")
    else:
        for target in sorted(REQUIRED_TARGETS - seen_targets):
            errors.append(f"missing required redeploy target '{target}'")

    return (errors, counts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate self-host & redeploy playbook")
    default_root = Path(__file__).resolve().parent.parent
    ap.add_argument("--root", default=str(default_root))
    ap.add_argument("--playbook", default="docs/architecture/selfhost-and-redeploy-playbook.md")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    playbook = Path(args.playbook)
    if not playbook.is_absolute():
        playbook = root / playbook

    errors, counts = validate_playbook(playbook, root)
    if errors:
        for err in errors:
            print(f"verify-redeploy-playbook: ERROR: {err}", file=sys.stderr)
        return 1
    summary = ", ".join(f"{k}={v}" for k, v in counts.items() if v or k == "rows")
    print(f"verify-redeploy-playbook: OK ({summary})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
