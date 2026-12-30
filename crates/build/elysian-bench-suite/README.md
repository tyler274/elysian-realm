# elysian-bench-suite

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) cross-workload
benchmarking and regression-ratchet suite emitting `elyos-bench-suite/v1` JSON
(`DAB-1037`, `DAB-1025`).

## Modules

- `workload`: ElyOS vs Linux 7.4 latency and throughput comparison with explicit
  `EvidenceSource` provenance (`SyntheticOffline` vs `HardwareMeasured`).
- `allocator`: `ElyMalloc` allocation count/byte zero-leak and metadata overhead
  accounting.
- `linker`: `ElyLD` vs `LLD`/`Mold` link-time comparison and fail-closed
  basis-point regression ratchet.
- `ledger`: lock-free single-word packed `AtomicBenchLedger` with absorbing seal
  latch (verified under Loom DPOR).
- `report`: deterministic canonical `elyos-bench-suite/v1` JSON report emitter.

Zero external runtime dependencies and zero C/C++ sources.
