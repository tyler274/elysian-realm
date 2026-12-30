# `elysian-nested-overhead-bench`

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency Zen 5 benchmark harness comparing **L0 (bare-metal host)** vs **L1 (nested-SVM sub-host VM)** vs **L2 (nested Elysia guest)** overhead for Wave 89 Track `89G` (`DAB-1581`).

## Workloads

- `instant_now_10k`: timer/clocksource read latency (`std::time::Instant::now` back-to-back).
- `stat_tmp_10k`: VFS metadata syscall round-trip (`std::fs::metadata`).
- `pipe_alloc_4k_2k`: 4 KiB heap allocation, page touch, checksum, and drop.
- `compute_fnv64_10k`: deterministic pure-CPU FNV-1a digest over a 4 KiB buffer (sanity baseline).
- Overhead ratio calculation in basis points (`overhead_bps`, `10_000 = 1.00x`, saturating, `u64` fast path avoiding CBMC `6.11.0` `u128` symbolic division `SIGFPE`).
- Lock-free single-word `AtomicRunLatch` with absorbing fault bit (`LATCH_FAULT_BIT`).

## Running

```sh
cargo run --release -p elysian-nested-overhead-bench --bin nested-overhead-bench
cargo test -p elysian-nested-overhead-bench
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-nested-overhead-bench loom_tests
```

Results and the reconciled `DAB-638` hardware matrix live in `docs/benchmarks/m32-l0-l1-l2-zen5-overhead.md` and `tests/l1-zen5-overhead-report.json`.
