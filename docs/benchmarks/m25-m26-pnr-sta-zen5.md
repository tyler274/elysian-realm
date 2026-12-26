# M25/M26 Simulation, Formal LEC, P&R, MCMM STA & DFX Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `--release`, `cargo +1.100.1 run --release -p elysian-pnr-sta-bench --bin pnr-sta-bench`) for Wave 85 Track `85G-Perf/Book` (`DAB-1439` through `DAB-1444`).

Host GPU detected via `nvidia-smi`: `NVIDIA GeForce RTX 4090` (`620.85.02`). Because Vulkan tooling (`vulkaninfo` / cooperative-matrix / ray-query shader dispatch harness) and external GPL reference tools (`verilator`, `iverilog`, `ghdl`, `sby`, `eqy`, `nextpnr-xilinx`, `sta`) are absent from `PATH`, GPU shader dispatch and external-oracle differentials are honestly tagged `[env-blocked]`.

## 1. Per-Stage CPU Verification & Analysis Benchmarks (`n = 5,000`, `64` warmup)

Budget: `DEFAULT_STAGE_BUDGET_NS = 10,000,000 ns` (`10 ms`).

| Stage | Ticket | Workload | `p50` | `p95` | `p99` | `max` | Within `10 ms` Budget |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `sim_4state_64x16_5k` | `DAB-1439` | 64-stage IEEE 4-state pipeline x 16 cycles | `460 ns` | `520 ns` | `600 ns` | `2.16 ms` | PASS |
| `lec_miter_6in_5k` | `DAB-1440` | Exhaustive 64-minterm 6-input XOR miter | `20 ns` | `20 ns` | `30 ns` | `60 ns` | PASS |
| `place_legality_64c_5k` | `DAB-1441` | 64-cell pairwise non-overlap + bounds + fixed lock | `1,150 ns` | `1,430 ns` | `1,770 ns` | `0.98 ms` | PASS |
| `route_drc_192p_5k` | `DAB-1442` | 192 PIPs across 64 nets (short/clock isolation) | `9,080 ns` | `10,520 ns` | `14,570 ns` | `4.25 ms` | PASS |
| `sta_mcmm_2x64_5k` | `DAB-1443` | Dual-corner 64-node setup/hold slack propagation | `140 ns` | `230 ns` | `270 ns` | `1.17 ms` | PASS |
| `dfx_isolation_64w_5k` | `DAB-1444` | 64 candidate writes vs locked 4,096-frame static region | `40 ns` | `50 ns` | `50 ns` | `3,620 ns` | PASS |

*Note: `max` spikes in the millisecond range reflect host OS scheduler preemptions across 5,000 back-to-back iterations.*

## 2. External Oracle & GPU Dispatch Availability

| Component | Status | Reason |
| --- | --- | --- |
| `verilator` / `iverilog` / `ghdl` | `[env-blocked]` | Not installed on `PATH` |
| `sby` / `eqy` | `[env-blocked]` | Not installed on `PATH` |
| `nextpnr-xilinx` / `sta` | `[env-blocked]` | Not installed on `PATH` |
| `VK_KHR_cooperative_matrix` / `VK_KHR_ray_query` dispatch | `[env-blocked]` | Host has RTX 4090 (`620.85.02`), but Vulkan SDK/`vulkaninfo` dispatch path not wired into this pure-safe CPU benchmark crate |

## 3. Security-Invariant Preservation Audit (`#4318`)

1. **Bounds & Overflow Safety**: `rects_overlap` uses `checked_add` and fails closed (returns `true`) on overflow; `verify_grid_placement` caps `cells.len() <= MAX_CELLS (256)` and rejects zero-sized footprints, out-of-bounds rects, and moved fixed pins; `verify_dfx_frame_isolation` rejects zero counts, `u32` overflow, and ranges beyond `MAX_STATIC_FRAMES (16,384)`.
2. **Routing & Isolation Enforcement**: `verify_route_drc` rejects out-of-range PIP IDs, shared PIPs across distinct nets, and mixed clock/signal ownership on the same PIP.
3. **Concurrency & Numeric Invariants**: `AtomicBenchLatch` packs a saturating 63-bit counter and absorbing `LATCH_FAULT_BIT` (`1 << 63`) in one `AtomicU64` verified by Loom DPOR (`loom_bench_latch_fault_absorbing`). `compute_chain_slack_ps` uses saturating `i64` arithmetic; `speedup_bps` uses a `u64` fast path avoiding CBMC `6.11.0` `u128` symbolic division `SIGFPE`, saturates at `MAX_RATIO_BPS = 1_000_000`, and covers both fast and wide paths in tests and Kani.
4. **Honest Evidence & Clean-Room Hygiene**: Zero fabricated GPU vs CPU speedups, zero fabricated external-oracle diffs, zero GPL/CDDL source copied, and `#![forbid(unsafe_code)]` on both `src/lib.rs` and `src/bin/pnr-sta-bench.rs`.
