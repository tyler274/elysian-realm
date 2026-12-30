# elynix-cargo-cas workspace

Standalone, zero-dependency, `#![forbid(unsafe_code)]` Rust workspace providing:

- **`elynix-cargo-cas`**: deterministic SHA-256 content-addressed `RUSTC_WRAPPER`
  and target-directory deduplication engine with OpenZFS CoW
  (`zfs snapshot`/`zfs clone`/block cloning), `FICLONE`/reflink, hardlink,
  Linux 7.4+/Elysia `dmabuf-nvme` zero-copy descriptor fast-path modeling, and
  buffered copy fallbacks, plus a worktree lease and GC manager.
- **`elynix-mcp`**: pure-safe JSON-RPC 2.0 stdio MCP server exposing 9 CAS and
  LSP tools backed by a multiplexed `rust-analyzer`/Nix LSP client sharing a
  deduplicated CoW `target/ra-cow` directory with strict workspace-root
  confinement.

## License

Dual-licensed under `MIT OR Apache-2.0`.
