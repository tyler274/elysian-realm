#!/usr/bin/env python3
"""Pure-stdlib CI guard verifying 100% subcrate README coverage and zero em dashes.

Usage:
  python3 -W error -B scripts/check-subcrate-readmes.py [--root PATH]
  python3 -W error -B scripts/check-subcrate-readmes.py --self-test
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tempfile

SKIP_DIRS = {".git", "target", "node_modules"}
PKG_RE = re.compile(r"^\[package\]", re.MULTILINE)
NAME_RE = re.compile(r'^name\s*=\s*"([^"]+)"', re.MULTILINE)


def scan_repo(root: Path) -> tuple[int, list[str], list[str]]:
    """Return (total_subcrates, missing_readmes, em_dash_violations)."""
    total = 0
    missing: list[str] = []
    em_dashes: list[str] = []

    for cargo in sorted(root.rglob("Cargo.toml")):
        if any(part in SKIP_DIRS for part in cargo.parts):
            continue
        text = cargo.read_text(encoding="utf-8", errors="replace")
        if not PKG_RE.search(text):
            continue
        crate_dir = cargo.parent
        rel = crate_dir.relative_to(root).as_posix()
        total += 1

        readme = None
        for candidate in ("README.md", "readme.md"):
            cand_path = crate_dir / candidate
            if cand_path.is_file():
                readme = cand_path
                break
        if readme is None:
            match = NAME_RE.search(text)
            name = match.group(1) if match else crate_dir.name
            missing.append(f"{rel} ({name})")
            continue

        content = readme.read_text(encoding="utf-8", errors="replace")
        if not content.strip():
            missing.append(f"{rel} (empty {readme.name})")
            continue
        if "\u2014" in content:
            em_dashes.append(readme.relative_to(root).as_posix())

    return total, missing, em_dashes


def self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ok = root / "crates" / "ok-crate"
        ok.mkdir(parents=True)
        (ok / "Cargo.toml").write_text('[package]\nname = "ok-crate"\n', encoding="utf-8")
        (ok / "README.md").write_text("# ok-crate\nClean readme.\n", encoding="utf-8")

        total, missing, em_dashes = scan_repo(root)
        assert (total, missing, em_dashes) == (1, [], []), (total, missing, em_dashes)

        miss = root / "crates" / "miss-crate"
        miss.mkdir(parents=True)
        (miss / "Cargo.toml").write_text('[package]\nname = "miss-crate"\n', encoding="utf-8")
        total, missing, em_dashes = scan_repo(root)
        assert total == 2 and len(missing) == 1 and not em_dashes

        (miss / "README.md").write_text("# miss \u2014 bad\n", encoding="utf-8")
        total, missing, em_dashes = scan_repo(root)
        assert total == 2 and not missing and len(em_dashes) == 1

    print("check-subcrate-readmes --self-test: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    total, missing, em_dashes = scan_repo(args.root.resolve())
    for item in missing:
        print(f"MISSING README: {item}", file=sys.stderr)
    for item in em_dashes:
        print(f"EM DASH (U+2014): {item}", file=sys.stderr)
    if missing or em_dashes:
        print(
            f"check-subcrate-readmes: FAIL (total={total}, missing={len(missing)}, em_dash={len(em_dashes)})",
            file=sys.stderr,
        )
        return 1
    print(f"check-subcrate-readmes: PASS ({total}/{total} subcrates documented, em_dash=0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
