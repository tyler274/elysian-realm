# M67.2 Rust Compression Library Adoption (`DAB-3671`)

## Overview

This document defines the opt-in adopt-and-extend rollout for replacing core C
compression shared libraries across Elysian Realm NixOS closures, following the
strategy recorded in
[`docs/architecture/c-library-closure-reimplementation-plan.md`](c-library-closure-reimplementation-plan.md).

Deliverables in this track:

- NixOS drop-in overlay module:
  [`nix/modules/elysian-rust-compression.nix`](../../nix/modules/elysian-rust-compression.nix)
  (`elysian.rustCompression`, `enable = false` default).
- Pure-Python symbol-parity auditor (`shell=False`, offline `--json-input`
  mode):
  [`scripts/audit-compression-symbols.py`](../../scripts/audit-compression-symbols.py).
- Offline unit tests:
  [`scripts/test_audit_compression_symbols.py`](../../scripts/test_audit_compression_symbols.py).

## Adoption Matrix

| SONAME | Stage | Upstream Rust Implementation | NixOS Module Controls |
| --- | --- | --- | --- |
| `libz.so.1` | Active | Trifecta Tech Foundation `zlib-rs` (`libz-rs-sys-cdylib`) | `zlibBackend`, `zlibPackage` |
| `libbz2.so.1` | Active | Trifecta Tech Foundation `libbzip2-rs` | `bzip2Backend`, `bzip2Package` |
| `libzstd.so.1` | Staged | `ruzstd` (C-ABI shim) | `enableZstdHook`, `zstdPackage` |
| `liblzma.so.5` | Staged | `lzma-rs` (C-ABI shim) | `enableLzmaHook`, `lzmaPackage` |
| `libbrotlidec.so.1` | Staged | `rust-brotli` (C-ABI shim) | `enableBrotliHook`, `brotliPackage` |

## Safety and Rollout Controls

1. **Side-effect free default**: `elysian.rustCompression.enable` defaults to
   `false`; importing the module alters no packages, session variables, or
   tmpfiles rules until explicitly opted in.
2. **Safe overlay path**: `overlayDir` (default
   `/run/elysian-rust-compression/lib`) is validated with a case-insensitive
   prefix-boundary `isSafeAbsPath` denylist rejecting `/dev`, `/etc`, `/boot`,
   `/proc`, `/sys`, `/tmp`, `/var/tmp`, `/home`, `/root`, `/rpool`,
   `/nix/store`, `/var/lib/sbctl`, trailing slashes, and traversal segments.
3. **Explicit `LD_LIBRARY_PATH` opt-in**: `enableLdLibraryPath` defaults to
   `false` and asserts at least one concrete package is configured before
   exposing `overlayDir`.
4. **Staged hook fail-closed assertions**: enabling `enableZstdHook`,
   `enableLzmaHook`, or `enableBrotliHook` fails evaluation unless the
   corresponding package option is non-null.
5. **No silent global rebuilds**: `enableNixpkgsOverlay` defaults to `false`
   and exposes scoped metadata under `pkgs.elysianRustCompression` rather than
   forcibly rebuilding the full nixpkgs graph.

## Verification Workflow

Offline symbol-parity fixture verification:

```sh
python3 -W error -B scripts/audit-compression-symbols.py \
  --json-input /path/to/compression-symbols.json \
  --format markdown \
  --fail-on-missing
```

Candidate shared-object inspection against a consumer ELF binary:

```sh
python3 -W error -B scripts/audit-compression-symbols.py \
  --elf /path/to/libz.so.1 \
  --soname libz.so.1 \
  --demand-elf /path/to/consumer \
  --fail-on-missing
```

## Status and Honest Gaps (`PendingLive`)

- **Local/CI verified**: module syntax/formatting/eval matrix, offline
  symbol-parity checker logic, and unit tests.
- **`PendingLive`**: building concrete `libz-rs-sys-cdylib` / `libbzip2-rs`
  packages in Nix, running differential fuzzing/oracle suites against reference
  C `zlib`/`bzip2`, verifying symbol parity on real L1/L2 ELF binaries, and
  measuring closure-size or throughput deltas via `audit-c-closures.py`.
