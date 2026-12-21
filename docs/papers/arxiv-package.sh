#!/usr/bin/env bash
# Deterministic, --shell-escape-free arXiv tarball packager for Elysia papers P1-P8.
#
# Usage:
#   ./docs/papers/arxiv-package.sh <paper-dir> <output-tar-gz>
#
# Fails closed if any TeX/STY file contains `\write18` / `--shell-escape`,
# if `references.bib` is missing, or if any `\cite{...}` key is unresolved.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <paper-dir> <output-tar-gz>" >&2
    exit 2
fi

PAPER_DIR="$1"
OUT_TGZ="$2"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIB_FILE="$REPO_ROOT/docs/references/references.bib"
STY_FILE="$SCRIPT_DIR/elysia-paper.sty"

if [ ! -f "$PAPER_DIR/main.tex" ]; then
    echo "error: missing $PAPER_DIR/main.tex" >&2
    exit 1
fi
if [ ! -f "$BIB_FILE" ]; then
    echo "error: missing $BIB_FILE" >&2
    exit 1
fi
if [ ! -f "$STY_FILE" ]; then
    echo "error: missing $STY_FILE" >&2
    exit 1
fi

# Reject any shell-escape directive before packaging.
if grep -En '(\\write18|--shell-escape|-shell-escape|\\openout[[:space:]]*[0-9]+[[:space:]]*=[[:space:]]*\|)' "$PAPER_DIR"/*.tex "$STY_FILE" >/dev/null 2>&1; then
    echo "error: forbidden shell-escape directive detected in $PAPER_DIR or elysia-paper.sty" >&2
    exit 1
fi

# Validate that every \cite{KEY} resolves in references.bib.
python3 -B - "$PAPER_DIR/main.tex" "$BIB_FILE" <<'PY'
import re, sys
from pathlib import Path
tex = Path(sys.argv[1]).read_text(encoding="utf-8")
bib = Path(sys.argv[2]).read_text(encoding="utf-8")
keys = set(re.findall(r"@[A-Za-z]+\s*\{\s*([^,\s]+)\s*,", bib))
missing = []
for grp in re.findall(r"\\cite[a-zA-Z]*\{([^}]+)\}", tex):
    for k in (x.strip() for x in grp.split(",")):
        if k and k not in keys:
            missing.append(k)
if missing:
    print(f"error: unresolved citation key(s): {', '.join(sorted(set(missing)))}", file=sys.stderr)
    sys.exit(1)
PY

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp "$PAPER_DIR/main.tex" "$STAGE/main.tex"
cp "$STY_FILE" "$STAGE/elysia-paper.sty"
cp "$BIB_FILE" "$STAGE/references.bib"

# Deterministic tarball (fixed mtime, sorted names, zero uid/gid leak).
mkdir -p "$(dirname "$OUT_TGZ")"
tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner \
    -C "$STAGE" -czf "$OUT_TGZ" main.tex elysia-paper.sty references.bib
sha256sum "$OUT_TGZ"
