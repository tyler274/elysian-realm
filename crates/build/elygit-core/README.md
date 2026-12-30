# elygit-core

Pure-Rust, zero-C, `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` Git core
validation and transaction engine (`M17.1`, `DAB-1050` / `DAB-1049`).

Zero external runtime dependencies; `loom` is dev-only under `cfg(loom)`.

## Modules

- `object`: SHA-1 (20-byte) / SHA-256 (32-byte) `ObjectId`, hex codecs, and
  overflow-free Git object header parsing (`blob`, `tree`, `commit`, `tag`).
- `fsck`: Strict Git `fsck` tree-entry and path-traversal validator rejecting
  `.`, `..`, `.git` spoofing (ASCII case, NTFS trailing dots/spaces, `git~1`,
  and HFS+ ignorable codepoints), NUL bytes, path separators, invalid octal
  modes, duplicate names, and unsorted tree entries.
- `refs`: `git-check-ref-format` refname validation, atomic `.lock` +
  compare-and-swap ref-update transaction engine, and lock-free
  `RefTransactionFence` verified under Loom DPOR.
- `pack_index`: Packfile delta-chain acyclicity and bounded-depth validation,
  plus Git Index v2/v3/v4 header, sorted-path, and conflict-stage (`0..=3`)
  validation.

## Verification

- Verus SMT: `formal/verus/elygit_core_invariants.rs` (registered in
  `formal/proof-manifest.d/w58d-elygit-core.toml`)
- Loom DPOR: `RUSTFLAGS="--cfg loom" cargo test -p elygit-core --lib`
- Kani CBMC: `cargo kani -p elygit-core --solver cadical --output-format=terse -j`
- Miri Tree Borrows: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elygit-core --lib`
- Zero-C guard: `python3 scripts/check-zero-c-deps.py`
