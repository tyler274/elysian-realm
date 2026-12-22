# elynix-mcp

Pure-safe JSON-RPC 2.0 stdio Model Context Protocol (MCP) server and
multiplexed `rust-analyzer`/Nix LSP bridge sharing a deduplicated CoW
`target/ra-cow` directory.

## Tools

- `cas_stats`: report cache hits, misses, poisoned rejections, and dedup savings.
- `worktree_seed_target`: seed a worktree target directory via best CoW backend.
- `worktree_gc`: run lease-aware garbage collection (dry-run by default).
- `cargo_check_cached`: run `cargo check` with `RUSTC_WRAPPER=elynix-cargo-cas`.
- `lsp_diagnostics`: collect diagnostics for a workspace-confined file.
- `lsp_hover`: request hover documentation at a line/character position.
- `lsp_definition`: resolve symbol definition location.
- `lsp_symbols`: list document symbols in a workspace-confined file.
- `lsp_references`: locate symbol references in the workspace.

## Safety

- `#![forbid(unsafe_code)]` across the entire crate.
- Strict workspace-root confinement blocks `..` traversal, NUL bytes, symlink
  escapes, and out-of-root paths.
- Read-only by default; mutating operations require explicit opt-in flags.

## License

Dual-licensed under `MIT OR Apache-2.0`.
