# elysian-power-cat-oracle

Standalone `#![no_std]`, `#![forbid(unsafe_code)]`, zero-runtime-dependency
power, thermal, and cache-partitioning oracle for Elysian Realm
(`DAB-531`, `DAB-532`, `DAB-330`).

## Covered Subsystems

- **Intel HWP / ITMT / Thread Director HFI (`DAB-531`)**: HWP request
  validation, HFI thermal-IRQ header parsing, and monotonic sequence checks.
- **ARM64 / Apple Silicon SCMI v3.x / CPPC / AMU FIE + EAS (`DAB-532`)**:
  SCMI performance domain bounds, checked AMU frequency-invariant utilization
  math, and deterministic Energy-Aware Scheduling (EAS) CPU selection.
- **AMD Zen 5 L3 CAT/CDP + MBA (`DAB-330`)**: strict contiguous CLOS bitmask
  validation, CDP code/data mask allocator, MBA bandwidth-delay clamping, and
  lock-free CLOS slot claiming.

## Verification

- Host unit tests: `cargo +1.100.1 test --target x86_64-unknown-linux-gnu`
- Miri strict-provenance Tree Borrows (leak check enabled)
- Loom DPOR concurrency check (`--cfg loom`)
- Kani bounded proofs (`src/kani_proofs.rs`, no assumptions)
- Verus unbounded proofs (`verus/power_cat_invariants.rs`)

Note: These pure-safe models verify contracts offline and do not replace
bare-metal MSR/SCMI/PQOS hardware bring-up on target silicon.
