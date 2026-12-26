# `elysian-pnr-sta-bench`

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency Zen 5 benchmark harness for Wave 85 Track `85G-Perf/Book` (`DAB-1439` through `DAB-1444`).

## Scope

- IEEE 4-state logic simulation chain (`85A`, `DAB-1439`).
- Exhaustive 6-input combinational XOR miter LEC check (`85B`, `DAB-1440`).
- Fail-closed CPU placement legality verifier (`85C`, `DAB-1441`).
- Fail-closed CPU routing DRC & PIP uniqueness verifier (`85D`, `DAB-1442`).
- Dual-corner MCMM DAG static timing slack propagation (`85E`, `DAB-1443`).
- PR/DFX static-region frame-isolation verifier (`85F`, `DAB-1444`).
- Single-word lock-free `AtomicBenchLatch` with absorbing fault bit (`LATCH_FAULT_BIT`).

## Running

```sh
cargo run --release -p elysian-pnr-sta-bench --bin pnr-sta-bench
cargo test -p elysian-pnr-sta-bench
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-pnr-sta-bench loom_tests
```

Results and the `#4318` 4-point security-invariant audit live in `docs/benchmarks/m25-m26-pnr-sta-zen5.md`.
