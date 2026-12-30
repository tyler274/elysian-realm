# elynix-cargo-cas

Deterministic content-addressed `RUSTC_WRAPPER`, atomic crash-safe blob store,
OpenZFS CoW/reflink/hardlink target seeder, NVMe DMA-BUF zero-copy transfer
descriptor, and lease-aware GC manager for parallel Cargo worktrees.

## Safety

- `#![forbid(unsafe_code)]` across the entire crate.
- Zero external runtime dependencies.
- Atomic publish (`temp -> SHA-256 verify -> rename`) and fail-closed digest
  verification on every cache read prevent corrupted or truncated blobs from
  being promoted or served.
- Active worktree leases and pinned roots protect live targets from eviction.

## CLI Usage

```sh
# Use as Cargo's RUSTC_WRAPPER
RUSTC_WRAPPER=elynix-cargo-cas ELYX_CAS_DIR=/path/to/cas cargo build

# Inspect CAS statistics
elynix-cargo-cas stats --cas-dir /path/to/cas

# Seed a new worktree target directory using best available CoW backend
elynix-cargo-cas seed-target --source /src/target --dest /dst/target --worktree wt-a --cas-dir /path/to/cas

# Garbage-collect unleased blobs and expired worktree leases
elynix-cargo-cas gc --cas-dir /path/to/cas --dry-run

# Verify integrity of all blobs in the store
elynix-cargo-cas verify --cas-dir /path/to/cas
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
