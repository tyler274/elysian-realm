# `elysian-hsrforge-oracle`

Pure-safe hsrforge E2E pipeline oracle: SeaORM/SQLite catalog integrity, music cue timing/loop/crossfade invariants, fictionary cross-reference DAG/citation validator, and self-hosted Forge CI runner

## Metadata

- **Repository:** [`tyler274/elysian-realm`](https://github.com/tyler274/elysian-realm)
- **Path:** `crates/elysian-hsrforge-oracle`
- **Version:** `0.1.0`
- **License:** `MIT OR Apache-2.0`
- **Properties:** `#![no_std]`, `#![forbid(unsafe_code)]`, Kani harnesses, Loom DPOR tests, Library crate

## Modules

- `src/catalog.rs`
- `src/cue.rs`
- `src/fictionary.rs`
- `src/fixtures.rs`
- `src/kani_proofs.rs`
- `src/loom_tests.rs`
- `src/pipeline.rs`
- `src/tests.rs`

## Build & Test

```sh
cargo test -p elysian-hsrforge-oracle
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
