# elysian-oci-oracle

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency OCI/Dockerfile/K8s security validator, MicroVM isolation checker, GPU/DMA-BUF P2P cross-tenant fence guard, container breakout probe suite, and lock-free ZFS dataset teardown auditor (`DAB-605`).

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Modules

- `spec_validator`: OCI/Dockerfile/K8s pod-spec policy validator rejecting privileged mode, host namespaces, unmapped UID 0, dangerous Linux capabilities, writable `hostPath` mounts, and sensitive host paths.
- `isolation`: MicroVM isolation checker, GPU/DMA-BUF P2P cross-tenant fence and IOMMU aperture guard, and container breakout probe suite (`userns` escape, cgroup `release_agent`, symlink traversal, `procfs` leak).
- `zfs_teardown`: lock-free ZFS dataset zero-leak teardown-vs-reap state machine (`ACTIVE -> DRAINING -> REAPING -> REAPED`) with `cfg(loom)`-aware atomics.
- `loom_tests`: Loom DPOR concurrency proofs for concurrent teardown vs ZFS reap.
- `kani_proofs`: zero-`kani::assume` bounded model checking proofs.

## Usage

```sh
cargo +1.100.1 test --target x86_64-unknown-linux-gnu
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --lib --release --target x86_64-unknown-linux-gnu -- loom_
cargo-kani kani -j --solver cadical --output-format terse
```

## Safety and Verification

- `#![no_std]` (with `std` only under `cfg(any(test, loom))`), `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`.
- Unbounded Verus SMT proofs live in `formal/verus/oci_breakout_oracle_invariants.rs`.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- License: MIT OR Apache-2.0.
