#!/usr/bin/env bash
# Non-blocking audit helper for eliminating legacy `curie` references
# (DAB-662 / M10g.1).
#
# Usage:
#   ./scripts/check-no-curie-refs.sh [PATH ...]
#   ./scripts/check-no-curie-refs.sh --strict [PATH ...]
#
# Without --strict, prints remaining matches and exits 0 (advisory audit mode
# while 23Q-1b / 23Q-2 / 23Q-4 migrations are in flight).
# With --strict, exits 1 if any match is found.
set -euo pipefail

STRICT=0
if [[ "${1:-}" == "--strict" ]]; then
  STRICT=1
  shift
fi

if [[ $# -eq 0 ]]; then
  TARGETS=(nix/packages/elysian-sandbox nix/packages/live-usb-oracle nix/packages/zfs-provision flake.nix src nix/tests .github/workflows/ci.yml)
else
  TARGETS=("$@")
fi

# Exclude this helper itself and build/VCS artifacts.
SELF_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
MATCHES="$(
  rg -in \
    --glob '!.git' \
    --glob '!target/**' \
    --glob '!__pycache__/**' \
    --glob '!*.pyc' \
    --glob "!${SELF_PATH}" \
    --glob '!scripts/check-no-curie-refs.sh' \
    'curie' "${TARGETS[@]}" 2>/dev/null || true
)"

if [[ -z "${MATCHES}" ]]; then
  echo "check-no-curie-refs: clean (0 matches across: ${TARGETS[*]})"
  exit 0
fi

COUNT="$(printf '%s\n' "${MATCHES}" | wc -l | tr -d ' ')"
echo "check-no-curie-refs: found ${COUNT} line(s) mentioning 'curie':"
printf '%s\n' "${MATCHES}"

if [[ "${STRICT}" -eq 1 ]]; then
  exit 1
fi
exit 0
