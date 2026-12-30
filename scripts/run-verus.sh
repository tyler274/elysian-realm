#!/usr/bin/env bash
set -euo pipefail

VERUS_TAG="release/0.2026.12.13.c2ee748"
VERUS_ARCHIVE="verus-0.2026.12.13.c2ee748-x86-linux.zip"
VERUS_SHA256="89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865"
VERUS_URL="https://github.com/verus-lang/verus/releases/download/${VERUS_TAG}/${VERUS_ARCHIVE}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${VERUS_CACHE_DIR:-${HOME}/.cache/elysia-verus}"
INSTALL_DIR="${CACHE_DIR}/0.2026.12.13.c2ee748"
VERUS_BIN="${VERUS_BIN:-${INSTALL_DIR}/verus-x86-linux/verus}"

if [[ ! -x "${VERUS_BIN}" ]]; then
    mkdir -p "${CACHE_DIR}"
    ARCHIVE_PATH="${CACHE_DIR}/${VERUS_ARCHIVE}"
    if [[ ! -f "${ARCHIVE_PATH}" ]]; then
        echo "Downloading ${VERUS_ARCHIVE}..."
        curl -fL --retry 3 -o "${ARCHIVE_PATH}.tmp" "${VERUS_URL}"
        mv "${ARCHIVE_PATH}.tmp" "${ARCHIVE_PATH}"
    fi
    echo "${VERUS_SHA256}  ${ARCHIVE_PATH}" | sha256sum -c -
    rm -rf "${INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}"
    python3 -m zipfile -e "${ARCHIVE_PATH}" "${INSTALL_DIR}"
    chmod +x "${VERUS_BIN}" "${INSTALL_DIR}/verus-x86-linux/z3" "${INSTALL_DIR}/verus-x86-linux/rust_verify" || true
fi

export RUSTUP_TOOLCHAIN="1.100.1-x86_64-unknown-linux-gnu"

if [[ -n "${NIX_CC:-}" ]] && [[ -z "${LD_LIBRARY_PATH:-}" ]]; then
    LIBSTDCXX_DIR="$(dirname "$(gcc -print-file-name=libstdc++.so.6 2>/dev/null || true)")"
    if [[ -d "${LIBSTDCXX_DIR}" ]]; then
        export LD_LIBRARY_PATH="${LIBSTDCXX_DIR}"
    fi
fi

FORMAL_DIR="${REPO_ROOT}/formal/verus"
PROOFS=()
if [[ -d "${FORMAL_DIR}" ]]; then
    while IFS= read -r proof; do
        PROOFS+=("${proof}")
    done < <(find "${FORMAL_DIR}" -maxdepth 2 -name '*.rs' | sort)
fi
if [[ -d "${REPO_ROOT}/crates" ]]; then
    while IFS= read -r proof; do
        PROOFS+=("${proof}")
    done < <(find "${REPO_ROOT}/crates" -path "${REPO_ROOT}/crates/xtask" -prune -o -path '*/target' -prune -o -path '*/proofs/verus/*.rs' -print | sort)
fi
if [[ ${#PROOFS[@]} -eq 0 ]]; then
    echo "error: no .rs proof files found in formal/verus/ or crates/**/proofs/verus/" >&2
    exit 1
fi

for proof in "${PROOFS[@]}"; do
    echo "=== Verifying $(basename "${proof}") ==="
    "${VERUS_BIN}" "${proof}"
done
