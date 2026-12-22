# elysian-net74-oracle

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency verification oracle for Linux 7.4 sparse ELF coredumps, `SO_PASSPIDFD_THREAD` thread-scoped pidfd credentials, TCP ROCCET congestion/pacing, and netfilter per-table `memcg` byte-accounting budgets (`DAB-542`).

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Modules

- `coredump`: ELF sparse coredump hole-skipping encoder and verifier (zero-page elision, `file_size <= virt_size`, monotonic file offsets, checked bounds).
- `pidfd_thread`: `SO_PASSPIDFD_THREAD` lock-free thread-scoped pidfd lifecycle (`OPEN -> DELIVERED -> CLOSED`, `cfg(loom)`-aware atomics, single-owner close, rejects expired or cross-tgid credentials).
- `tcp_roccet`: TCP ROCCET congestion-window and pacing state machine (bounded `cwnd`, monotonic sequence/ack window, pacing rate cap, ECN backoff).
- `nf_memcg`: netfilter per-table `memcg` byte-accounting budget (`charge`/`uncharge` conservation, fail-closed hard limit, zero underflow).
- `loom_tests`: Loom DPOR concurrency proofs for `ThreadPidfd`.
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
- Unbounded Verus SMT proofs live in `verus/net74_oracle_invariants.rs`.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- License: MIT OR Apache-2.0.
