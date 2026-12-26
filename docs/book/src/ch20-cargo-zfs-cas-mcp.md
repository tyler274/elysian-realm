# ZFS CoW Cargo CAS, NVMe DMA Transfer Path, LSP Bridge, and MCP Server

> **Status:** `[Shipped]` (`elynix-cargo-cas` and `elynix-mcp` JSON-RPC 2.0 server).

The standalone `crates/elynix-cargo-cas/` workspace provides deterministic
content-addressed Cargo compilation, copy-on-write target directory seeding,
and a pure-safe JSON-RPC 2.0 stdio MCP server for parallel Elysian Realm
worktrees.

## Architecture

1. **`elynix-cargo-cas` (zero external deps, `#![forbid(unsafe_code)]`)**:
   - Computes canonical length-prefixed SHA-256 compile keys over `rustc -vV`,
     normalized compiler flags (stripping worktree-local `--out-dir`, `-L`,
     `-C metadata`, and `-C extra-filename`), cache-relevant environment
     variables, source file digests, and external `.rlib`/`.rmeta` content
     digests.
   - Publishes blobs atomically (`temp -> flush -> SHA-256 verify -> rename`)
     and re-verifies every blob digest on read so corrupted or truncated blobs
     are never promoted or served.
   - Storage backend stack: OpenZFS snapshot/clone and block cloning (`bclone`),
     `FICLONE`/reflink (`cp --reflink=always`), POSIX hardlink, Linux 7.4+ /
     Elysia `dmabuf-nvme` 4 KiB-aligned zero-copy descriptor staging, and
     buffered copy fallback.
   - Worktree lease registry and GC engine ensure active leases and pinned
     roots are never evicted.
   - Lock-free per-event metric records under `stats.d/` eliminate cross-worktree
     lock contention during parallel builds.

2. **`elynix-mcp` (zero external deps, `#![forbid(unsafe_code)]`)**:
   - Exposes `cas_stats`, `worktree_seed_target`, `worktree_gc`,
     `cargo_check_cached`, `lsp_diagnostics`, `lsp_hover`, `lsp_definition`,
     `lsp_symbols`, and `lsp_references` over JSON-RPC 2.0 stdio.
   - Launches `rust-analyzer` or a Nix LSP with `CARGO_TARGET_DIR` pointed at
     the shared CoW `target/ra-cow` directory so editor indexing reuses cached
     artifacts instead of duplicating builds.
   - Confines every path strictly inside the workspace root, rejecting `..`
     traversal, NUL bytes, absolute escapes, and out-of-root symlinks. Mutating
     tools are disabled unless `--allow-write` is passed explicitly.

## Opt-in NixOS Module

`nix/modules/cargo-cas-dev.nix` exposes `elysian.dev.cargoCas.*` with
`enable = false` by default so existing host configurations remain unchanged
until opted in.

## Formal Verification & Testing

- **Kani** (zero `kani::assume`): proves compile-key determinism with a
  non-vacuity sensitivity witness, crash-safe atomic publish rejection of
  corrupted or truncated blobs, lease/GC preservation of live and pinned roots,
  `dmabuf-nvme` descriptor alignment and overflow safety, and MCP lexical
  workspace confinement with rejection witnesses.
- **Loom DPOR (`elysian-realm#112`, `DAB-759`)**: exhaustive concurrency
  checks in `crates/elynix-cargo-cas/elynix-cargo-cas/src/loom_tests.rs`.
- **Miri Tree Borrows** (leak detection enabled): runs all unit tests across
  both crates.
- **Multi-worktree E2E (`nix/packages/cargo-cas-e2e/run_e2e.py`)**: builds a
  4-crate Rust workspace across 3 parallel worktrees, asserts `>= 90%` warm
  cache hit rate, byte-identical output binaries, CoW/hardlink deduplication
  savings, poisoned-blob rejection and clean recovery, and a live MCP JSON-RPC
  2.0 + LSP diagnostics roundtrip.
