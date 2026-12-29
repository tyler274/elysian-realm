# elysian-simpipe-oracle

Clean-room (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]` black-box oracle harness
for comparing static ElyOS workloads against an optional, unmodified user-supplied
external `simpipe` executable (`DAB-3443`, Milestone M51.5).

## License isolation

`leondavi/simpipe` is `GPL-3.0-or-later`. This crate copies, vendors, links, and
derives **zero** source code, headers, binaries, or microarchitectural preset tables
from `simpipe`. Preset names (`teaching-5stage`, `edge-dual`, `mobile-octa`,
`server-16c-mesh`) are opaque CLI labels forwarded only over a confined subprocess
boundary when Mode 2 is explicitly invoked by the caller.

## Operating modes

- **Mode 1 (always-run CI, no external binary required):**
  - Deterministic manifest JSON and strict argv generation (`OracleManifest`)
  - Fail-closed subprocess confinement policy validation (`ConfinementPolicy`,
    `validate_binary_path_policy`, `validate_workload_mount`, `is_safe_arg`)
  - Zero-dependency strict flat-JSON parser for metrics and baseline budgets
    (`parse_metrics_json`, `parse_baseline_json`)
  - Non-regressing baseline budget comparator (`compare_against_baseline`)
  - Differential `riscv_hwprobe` and RVV 1.0 parity validation against
    `elysian-riscv64-model` (`verify_full_parity`)
  - Single-word lock-free absorbing fault latch (`AtomicOracleLatch`)
- **Mode 2 (opt-in external black-box runner, `std` feature):**
  - `run_external_oracle` executes an unmodified user-supplied `simpipe` binary
    under `env_clear()`, canonical non-symlink allowlisted binary path verification,
    strict safe-character argv validation, read-only mount inspection via
    `/proc/self/mountinfo`, wall-clock timeout with kill/reap, and bounded
    stdout/stderr reads.

## Formal verification

- Verus: `formal/verus/m51_5_simpipe_oracle.rs`
- Lean 4 (Core-only, zero `sorry`): `formal/lean/M51_5SimpipeOracle.lean`
- Kani (zero `kani::assume`): `src/kani_proofs.rs`
- Loom DPOR: `src/loom_tests.rs`
- Proof manifest: `formal/proof-manifest.d/m51-5-simpipe-oracle.toml`
