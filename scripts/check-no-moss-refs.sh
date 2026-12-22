#!/usr/bin/env bash
# Fail-closed guard against any case-insensitive `moss` substring anywhere in
# tracked text files, allowlisting only LICENSE, NOTICE, CHANGELOG.md, and this
# guard script itself.
set -euo pipefail

hits="$(git grep -inI 'moss' -- \
  ':!LICENSE' \
  ':!LICENSE-*' \
  ':!NOTICE' \
  ':!CHANGELOG.md' \
  ':!scripts/check-no-moss-refs.sh' || true)"

if [[ -n "$hits" ]]; then
  echo "check-no-moss-refs: FAILED (disallowed 'moss' substring matches):" >&2
  echo "$hits" >&2
  exit 1
fi

echo "check-no-moss-refs: clean (0 matches)"
