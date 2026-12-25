#!/usr/bin/env bash
# Regenerate committed ElyOS link-audit reports (`DAB-781`).
#
# Builds `selfhostCore`, the desktop example, and the LiveUSB system, then
# audits each closure with `elyos-link-audit` and writes compact JSON
# reports under nix/packages/elyos-link-audit/reports/. Each report records
# the exact derivation path, so CI (`ci.yml` `examples-eval`) rejects stale
# reports whenever flake inputs or configurations change.
#
# Usage: scripts/elyos-link-audit-regen.sh [--keep-going]
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/nix/packages/elyos-link-audit/reports"
CAPS="${ROOT}/nix/packages/elyos-link-audit/caps.json"
AUDIT=(nix run "${ROOT}#elyos-link-audit" --)
mkdir -p "${OUT}"

declare -A ATTR=(
  [selfhost-core]="${ROOT}#selfhostCore"
  [desktop]="${ROOT}#nixosConfigurations.example-full-stack-desktop.config.system.build.toplevel"
  [liveusb]="${ROOT}#nixosConfigurations.elysian-live-usb.config.system.build.toplevel"
)

mapfile -t SEED < <(nix eval --json "${ROOT}#legacyPackages.x86_64-linux.selfhostCoreSeedRoots" | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)))')
SEED_ARGS=()
for s in "${SEED[@]}"; do SEED_ARGS+=(--seed-root "$s"); done

for name in selfhost-core desktop liveusb; do
  attr="${ATTR[$name]}"
  drv="$(nix eval --raw "${attr}.drvPath")"
  out="$(nix build --no-link --print-out-paths "$@" "${attr}")"
  gate=()
  if [ "$name" = selfhost-core ]; then
    gate=(--require-all-elyld)
  fi
  "${AUDIT[@]}" "$out" --name "$name" --drv-path "$drv" --compact \
    "${SEED_ARGS[@]}" --json-out "${OUT}/${name}.json" "${gate[@]}" || true
done

echo "Reports written to ${OUT}. Update ${CAPS} only downward (shrink-only)."
