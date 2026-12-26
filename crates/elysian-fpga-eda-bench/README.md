# `elysian-fpga-eda-bench`

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency Zen 5 benchmark harness for Wave 84 Track 84F (`DAB-1434`, `DAB-1435`, `DAB-1437`, `DAB-1438`).

## Scope

- Sub-millisecond FPGA partial-reconfiguration (PR) slot state-machine and lease-cycle framing.
- 32-byte accelerator descriptor encode/validate overhead vs pure-CPU frame fallback baseline (physical FPGA offload is tagged `hardware_blocked`).
- Clean-room bounded And-Inverter Graph (AIG) strashing and 6-input truth-table equivalence micro-benchmark, with honest `env_blocked` detection when external `yosys` or `abc` binaries are absent.
- Single-word lock-free `AtomicBenchTelemetry` with an absorbing fault bit (`TELEMETRY_FAULTED_BIT`).

## Running

```sh
cargo run --release -p elysian-fpga-eda-bench --bin fpga-eda-bench
cargo test -p elysian-fpga-eda-bench
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-fpga-eda-bench loom_tests
```

Results and the `#4318` 4-point security-invariant audit live in `docs/benchmarks/m24-m25-fpga-eda-zen5.md`.
